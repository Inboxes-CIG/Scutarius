"""Phase 2 unit tests: state validation/renderers for L2 and VRRP.

Run on the VM (PyYAML required), e.g.:
  /opt/scutarius/venv/bin/python tests/phase2_unit.py
It never touches the live system configuration.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))

import interfaces as ifc  # noqa: E402
import rules  # noqa: E402

failures: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    if condition:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


def expect_error(name: str, fn) -> None:
    try:
        fn()
    except ifc.InterfaceError as exc:
        check(name, True, str(exc))
    else:
        check(name, False, "kein InterfaceError")


INV = [
    {"name": "wan0", "kind": "physical", "mac": "08:00:27:aa:00:01", "master": "", "addresses": []},
    {"name": "lan0", "kind": "physical", "mac": "08:00:27:aa:00:02", "master": "", "addresses": ["192.168.56.10/24"]},
    {"name": "dmz0", "kind": "physical", "mac": "08:00:27:aa:00:03", "master": "br0", "addresses": []},
    {"name": "lan1", "kind": "physical", "mac": "08:00:27:aa:00:04", "master": "", "addresses": []},
    {"name": "lan2", "kind": "physical", "mac": "08:00:27:aa:00:05", "master": "", "addresses": []},
]


def base_state() -> dict:
    return {
        "version": 2,
        "adopted": True,
        "zones": {
            "wan": {"label": "WAN", "color": "#f87171", "outbound": False, "management": False},
            "lan": {"label": "LAN", "color": "#34d399", "outbound": True, "management": True},
            "dmz": {"label": "DMZ", "color": "#fbbf24", "outbound": True, "management": False},
            "mgmt": {"label": "MGMT", "color": "#60a5fa", "outbound": False, "management": True},
        },
        "interfaces": [
            {"name": "wan0", "kind": "physical", "mac": "08:00:27:aa:00:01", "zone": "wan", "dhcp4": True},
            {"name": "lan0", "kind": "physical", "mac": "08:00:27:aa:00:02", "zone": "lan", "addresses": ["192.168.56.10/24"]},
            {
                "name": "br0",
                "kind": "bridge",
                "zone": "dmz",
                "members": ["dmz0"],
                "member_macs": {},
                "addresses": ["192.168.88.1/24", "fd00:88::1/64"],
                "stp": False,
            },
        ],
        "dns": {"upstream": ["1.1.1.1", "9.9.9.9"]},
    }


state = ifc.normalize_state(base_state(), INV)
names = {item["name"] for item in state["interfaces"]}
check("old bridge member synthesized as physical", "dmz0" in names, str(names))
br = next(i for i in state["interfaces"] if i["name"] == "br0")
check("bridge defaults", br["stp_mode"] == "none" and br["pvid"] == 1 and br["ethertype"] == "8100")
check("physical member has no L3", not next(i for i in state["interfaces"] if i["name"] == "dmz0")["addresses"])
check("state version >=5 with ipv6_server defaults", state["version"] >= 5 and state["vrrp"] == [] and state["dhcp_static"] == [] and state["dns_static"] == [] and all("ipv6_server" in i for i in state["interfaces"]))

# Loop protect requires bridge member with STP/RSTP
bad = base_state()
bad["interfaces"][1]["loop_protect"] = True
expect_error("loop-protect without bridge rejected", lambda: ifc.normalize_state(bad, INV))

# Build a comprehensive state with VLAN, bond, bridge VLAN filtering, RSTP/STP, VXLAN, VRRP
rich = copy.deepcopy(base_state())
rich["interfaces"][1].update(
    {
        "mtu": 9000,
        "arp_mode": "proxy-arp",
        "mac_override": "02:11:22:33:44:02",
        "autoneg": False,
        "speed": 1000,
        "duplex": "full",
        "pause_mode": "manual",
        "pause_rx": True,
        "pause_tx": False,
        "loop_protect": False,
    }
)
rich["interfaces"].extend(
    [
        {
            "name": "lan1",
            "kind": "physical",
            "mac": "08:00:27:aa:00:04",
            "zone": "dmz",
            "mtu": 9000,
            "arp_mode": "disabled",
        },
        {
            "name": "lan2",
            "kind": "physical",
            "mac": "08:00:27:aa:00:05",
            "zone": "dmz",
            "mtu": 9000,
            "arp_mode": "reply-only",
        },
        {
            "name": "bond0",
            "kind": "bond",
            "zone": "lan",
            "slaves": ["lan1", "lan2"],
            "mode": "802.3ad",
            "monitor": "mii",
            "mii_interval": 100,
            "transmit_hash_policy": "layer3+4",
            "min_links": 1,
            "lacp_rate": "fast",
            "lacp_active": True,
            "lacp_user_key": 7,
            "ad_select": "stable",
            "mtu": 9000,
            "arp_mode": "local-proxy-arp",
            "addresses": ["10.90.0.1/24"],
        },
        {
            "name": "bond0.30",
            "kind": "vlan",
            "zone": "dmz",
            "link": "bond0",
            "id": 30,
            "mtu": 1500,
            "arp_mode": "enabled",
            "mac": "02:11:22:33:44:30",
        },
    ]
)
rich_br = next(i for i in rich["interfaces"] if i["name"] == "br0")
rich_br["stp_mode"] = "rstp"
rich_br["stp_priority"] = 4096
rich_br["vlan_filtering"] = True
rich_br["pvid"] = 10
rich_br["ethertype"] = "88a8"
rich_br["members"] = ["dmz0", "bond0.30"]
rich_br["port_vlans"] = {
    "dmz0": {"pvid": 10, "tagged": [20, 30], "untagged": []},
    "bond0.30": {"pvid": 10, "tagged": [30], "untagged": []},
}
# dmz0 needs VLAN filtering's loop-protect tested on dmz0; STP active
dmz_item = {
    "name": "dmz0",
    "kind": "physical",
    "mac": "08:00:27:aa:00:03",
    "zone": "dmz",
    "mtu": 1500,
    "arp_mode": "enabled",
    "loop_protect": True,
}
rich["interfaces"].append(dmz_item)
rich["interfaces"].append(
    {
        "name": "vxlan200",
        "kind": "vxlan",
        "zone": "dmz",
        "link": "lan0",
        "id": 200,
        "family": "ipv6",
        "local": "fd00:56::10",
        "remote": "fd00:56::11",
        "port": 4789,
        "df": False,
        "mtu": 1450,
        "arp_mode": "proxy-arp",
        "bridge": None,
    }
)
rich["vrrp"] = [
    {
        "name": "vrrp-lan",
        "interface": "lan0",
        "vrid": 51,
        "priority": 150,
        "advert_int": 1,
        "preempt": True,
        "version": 2,
        "family": "ipv4",
        "auth_type": "simple",
        "auth_pass": "Secret12",
        "vips": ["192.168.56.250/24"],
    },
    {
        "name": "vrrp-v6",
        "interface": "bond0",
        "vrid": 52,
        "priority": 120,
        "advert_int": 2,
        "preempt": False,
        "version": 3,
        "family": "ipv6",
        "auth_type": "none",
        "auth_pass": "",
        "vips": ["fd00:56::250/64"],
    },
]

state = ifc.normalize_state(rich, INV)
by_name = {item["name"]: item for item in state["interfaces"]}
check("bond normalized", by_name["bond0"]["lacp_user_key"] == 7 and by_name["bond0"]["lacp_active"] is True)
check("vlan on bond normalized", by_name["bond0.30"]["link"] == "bond0")
check("bridge rstp/ports normalized", by_name["br0"]["stp_mode"] == "rstp" and by_name["br0"]["port_vlans"]["dmz0"]["tagged"] == [20, 30])
check("vxlan ipv6/df normalized", by_name["vxlan200"]["family"] == "ipv6" and by_name["vxlan200"]["df"] is False)
check("vrrp normalized", len(state["vrrp"]) == 2 and state["vrrp"][0]["name"] == "vrrp-lan")

# Netplan renderer
netplan_text = ifc.render_netplan(state)
import yaml  # noqa: E402

netplan_doc = yaml.safe_load(netplan_text)["network"]
check("netplan bonds present", "bond0" in netplan_doc.get("bonds", {}))
check(
    "netplan bond params",
    netplan_doc["bonds"]["bond0"]["parameters"].get("transmit-hash-policy") == "layer3+4"
    and netplan_doc["bonds"]["bond0"]["parameters"].get("min-links") == 1
    and netplan_doc["bonds"]["bond0"]["parameters"].get("lacp-rate") == "fast",
    json.dumps(netplan_doc["bonds"]["bond0"], indent=2),
)
check("netplan bridge params", netplan_doc["bridges"]["br0"]["parameters"] == {"stp": True, "priority": 4096})
check("netplan bridge members", netplan_doc["bridges"]["br0"]["interfaces"] == ["bond0.30", "dmz0"] or set(netplan_doc["bridges"]["br0"]["interfaces"]) == {"bond0.30", "dmz0"})
check("netplan vxlan ipv6", netplan_doc["tunnels"]["vxlan200"]["local"] == "fd00:56::10")
check("netplan vlan id", netplan_doc["vlans"]["bond0.30"]["id"] == 30)
check("netplan ethernet mtu/mac", netplan_doc["ethernets"]["lan0"]["mtu"] == 9000 and netplan_doc["ethernets"]["lan0"]["macaddress"] == "02:11:22:33:44:02")

# L2 script and keepalived/stp config
l2_text = ifc.render_l2_script(state)
check("l2 script has ethtool forced speed", 'ethtool -s "lan0" speed 1000 duplex full autoneg off' in l2_text)
check("l2 script has pause manual", 'ethtool -A "lan0" autoneg off rx on tx off' in l2_text)
check("l2 script has bridge vlan", 'bridge vlan add dev "dmz0" vid 10 pvid untagged' in l2_text and 'bridge vlan add dev "dmz0" vid 20' in l2_text)
check("l2 script has rstp", 'mstpctl setforcevers "br0" rstp' in l2_text and 'mstpctl settreeprio "br0" 0 1' in l2_text)
check("l2 script has vxlan df unset", 'type vxlan df unset' in l2_text)
check("l2 script has bond lacp", 'lacp_active on ad_user_port_key 7' in l2_text)
check("l2 script has arp modes", 'set_arp "lan1" "disabled"' in l2_text and 'set_arp "bond0" "local-proxy-arp"' in l2_text)
stp_conf = ifc.render_bridge_stp_conf(state)
check("bridge-stp lists rstp bridge", "MSTP_BRIDGES='br0'" in stp_conf)
keepalived_text = ifc.render_keepalived(state)
check("keepalived v2 auth", "vrrp_instance vrrp-lan" in keepalived_text and "auth_type PASS" in keepalived_text and "auth_pass Secret12" in keepalived_text)
check("keepalived v3 ipv6 native", "vrrp_instance vrrp-v6" in keepalived_text and "native_ipv6" in keepalived_text and "nopreempt" in keepalived_text)
check("keepalived v3 no auth", keepalived_text.count("authentication {") == 1)

# dnsmasq excludes enslaved ports
dns_text, _ = ifc.render_dnsmasq(state)
check("dnsmasq excludes enslaved", "interface=bond0.30" not in dns_text)

# Firewall renderer includes VRRP + excludes enslaved interfaces
fw_text = rules.render_firewall(
    {
        "wan_if": "wan0",
        "lan_if": "lan0",
        "lan_net": "192.168.56.0/24",
        "wg_net": "10.10.0.0/24",
        "wg_port": 51820,
        "ipsec_pool": "10.20.0.0/24",
        "gui_port": 8443,
    },
    [],
    [],
    state,
    [],
    [],
    {"srcnat": [], "dstnat": []},
    None,
    [],
    None,
)
check("firewall vrrp ipv4 rule", 'iifname "lan0" ip protocol 112 accept' in fw_text)
check("firewall vrrp ipv6 rule", 'iifname "bond0" ip6 nexthdr 112 accept' in fw_text)
check("firewall management excludes slaves", 'iifname "dmz0" tcp dport 22' not in fw_text)
check("firewall lan0 management", 'iifname "lan0" tcp dport 8443 accept' in fw_text)

# Static DHCP leases and static DNS entries
static_state = copy.deepcopy(base_state())
static_br = next(i for i in static_state["interfaces"] if i["name"] == "br0")
static_br.update(
    {
        "dhcp_server": {
            "enabled": True,
            "start": "192.168.88.100",
            "end": "192.168.88.200",
            "lease": "12h",
        },
        "dns": {"enabled": True},
    }
)
static_state["dhcp_static"] = [
    {
        "id": "lease1",
        "interface": "br0",
        "mac": "08:00:27:aa:bb:cc",
        "ip": "192.168.88.50",
        "hostname": "printer",
    }
]
static_state["dns_static"] = [
    {"id": "dns1", "name": "printer.lab", "type": "A", "value": "192.168.88.50"},
    {"id": "dns2", "name": "printer.lab", "type": "AAAA", "value": "fd00:88::50"},
    {"id": "dns3", "name": "alias.lab", "type": "CNAME", "value": "printer.lab"},
]
static_norm = ifc.normalize_state(static_state, INV)
check(
    "static dhcp/dns normalized",
    static_norm["dhcp_static"][0]["hostname"] == "printer"
    and len(static_norm["dns_static"]) == 3,
)
static_dnsmasq, static_active = ifc.render_dnsmasq(static_norm)
check(
    "dnsmasq renders dhcp-host static lease",
    "dhcp-host=08:00:27:aa:bb:cc,192.168.88.50,printer" in static_dnsmasq,
)
check(
    "dnsmasq renders host-record A+AAAA",
    "host-record=printer.lab,192.168.88.50,fd00:88::50" in static_dnsmasq,
)
check(
    "dnsmasq renders cname",
    "cname=alias.lab,printer.lab" in static_dnsmasq,
)
check("dnsmasq active with static DNS", static_active == 1)

dns_only = copy.deepcopy(base_state())
dns_only["dns_static"] = [
    {"id": "onlydns", "name": "only.lab", "type": "A", "value": "192.168.88.60"}
]
dns_only_norm = ifc.normalize_state(dns_only, INV)
dns_only_text, dns_only_active = ifc.render_dnsmasq(dns_only_norm)
check(
    "static DNS alone enables dnsmasq config",
    dns_only_active == 1 and "host-record=only.lab,192.168.88.60" in dns_only_text,
)


def static_variant(lease=None, dns=None, enable_dhcp=True):
    s = copy.deepcopy(base_state())
    br = next(i for i in s["interfaces"] if i["name"] == "br0")
    if enable_dhcp:
        br.update(
            {
                "dhcp_server": {
                    "enabled": True,
                    "start": "192.168.88.100",
                    "end": "192.168.88.200",
                    "lease": "12h",
                },
                "dns": {"enabled": True},
            }
        )
    if lease is not None:
        s["dhcp_static"] = lease
    if dns is not None:
        s["dns_static"] = dns
    return lambda: ifc.normalize_state(s, INV)


expect_error(
    "static lease outside subnet rejected",
    static_variant(lease=[{"interface": "br0", "mac": "08:00:27:aa:bb:cc", "ip": "192.168.99.50"}]),
)
expect_error(
    "static lease router IP rejected",
    static_variant(lease=[{"interface": "br0", "mac": "08:00:27:aa:bb:cc", "ip": "192.168.88.1"}]),
)
expect_error(
    "static lease invalid MAC rejected",
    static_variant(lease=[{"interface": "br0", "mac": "zz:00:27:aa:bb:cc", "ip": "192.168.88.50"}]),
)
expect_error(
    "static lease without DHCP server rejected",
    static_variant(lease=[{"interface": "br0", "mac": "08:00:27:aa:bb:cc", "ip": "192.168.88.50"}], enable_dhcp=False),
)
expect_error(
    "duplicate static lease IP rejected",
    static_variant(
        lease=[
            {"interface": "br0", "mac": "08:00:27:aa:bb:cc", "ip": "192.168.88.50"},
            {"interface": "br0", "mac": "08:00:27:aa:bb:cd", "ip": "192.168.88.50"},
        ]
    ),
)
expect_error(
    "DNS AAAA with IPv4 rejected",
    static_variant(dns=[{"name": "v6.lab", "type": "AAAA", "value": "192.168.88.50"}]),
)
expect_error(
    "duplicate DNS A name rejected",
    static_variant(
        dns=[
            {"name": "dup.lab", "type": "A", "value": "192.168.88.50"},
            {"name": "dup.lab", "type": "A", "value": "192.168.88.51"},
        ]
    ),
)
expect_error(
    "DNS CNAME conflict rejected",
    static_variant(
        dns=[
            {"name": "conf.lab", "type": "A", "value": "192.168.88.50"},
            {"name": "conf.lab", "type": "CNAME", "value": "other.lab"},
        ]
    ),
)
expect_error(
    "invalid DNS name rejected",
    static_variant(dns=[{"name": "bad_name.lab", "type": "A", "value": "192.168.88.50"}]),
)
expect_error(
    "DNS CNAME self target rejected",
    static_variant(dns=[{"name": "self.lab", "type": "CNAME", "value": "self.lab"}]),
)

# Negative validations
def with_extra(extra, mutate=None):
    s = copy.deepcopy(base_state())
    s["interfaces"].extend(extra)
    if mutate:
        mutate(s)
    return lambda: ifc.normalize_state(s, INV)


expect_error(
    "bridge member with IP rejected",
    with_extra([{"name": "lan1", "kind": "physical", "mac": "08:00:27:aa:00:04", "zone": "dmz", "addresses": ["10.0.0.1/24"]}],
               lambda s: next(i for i in s["interfaces"] if i["name"] == "br0")["members"].append("lan1")),
)
expect_error(
    "bond slave type rejected",
    with_extra([
        {"name": "lan1", "kind": "physical", "mac": "08:00:27:aa:00:04", "zone": "dmz"},
        {"name": "bond0", "kind": "bond", "zone": "lan", "slaves": ["dmz0"], "mode": "active-backup"},
    ]),
)
expect_error(
    "bond MTU > slave MTU rejected",
    with_extra([
        {"name": "lan1", "kind": "physical", "mac": "08:00:27:aa:00:04", "zone": "dmz", "mtu": 1500},
        {"name": "bond0", "kind": "bond", "zone": "lan", "slaves": ["lan1"], "mode": "active-backup", "mtu": 9000, "addresses": ["10.90.0.1/24"]},
    ]),
)
expect_error(
    "vlan on vlan rejected",
    with_extra([
        {"name": "lan1", "kind": "physical", "mac": "08:00:27:aa:00:04", "zone": "dmz"},
        {"name": "lan1.10", "kind": "vlan", "zone": "dmz", "link": "lan1", "id": 10},
        {"name": "lan1.10.20", "kind": "vlan", "zone": "dmz", "link": "lan1.10", "id": 20},
    ]),
)
expect_error(
    "bridge cycle rejected",
    with_extra([
        {"name": "lan1", "kind": "physical", "mac": "08:00:27:aa:00:04", "zone": "dmz"},
        {"name": "brx", "kind": "bridge", "zone": "dmz", "members": ["lan1"], "addresses": ["10.80.0.1/24"]},
        {"name": "lan1.10", "kind": "vlan", "zone": "dmz", "link": "lan1", "id": 10, "addresses": ["10.70.0.1/24"]},
    ]),
)
expect_error(
    "bridge pvid tagged rejected",
    with_extra([], lambda s: next(i for i in s["interfaces"] if i["name"] == "br0").update(
        {"vlan_filtering": True, "port_vlans": {"dmz0": {"pvid": 10, "tagged": [10], "untagged": []}}}
    )),
)
expect_error(
    "bridge priority invalid rejected",
    with_extra([], lambda s: next(i for i in s["interfaces"] if i["name"] == "br0").update({"stp_mode": "stp", "stp_priority": 1000})),
)
expect_error(
    "vrrp v3 auth rejected",
    lambda: ifc.normalize_state(
        {**base_state(), "vrrp": [{"name": "v3bad", "interface": "lan0", "vrid": 9, "version": 3, "family": "ipv4", "auth_type": "simple", "auth_pass": "Secret12", "vips": ["192.168.56.251/24"]}]},
        INV,
    ),
)
expect_error(
    "vrrp v2 ipv6 rejected",
    lambda: ifc.normalize_state(
        {**base_state(), "vrrp": [{"name": "v2v6", "interface": "lan0", "vrid": 9, "version": 2, "family": "ipv6", "auth_type": "none", "vips": ["fd00:1::1/64"]}]},
        INV,
    ),
)
expect_error(
    "vrrp v3 IPv6 vip mismatch rejected",
    lambda: ifc.normalize_state(
        {**base_state(), "vrrp": [{"name": "v3v6", "interface": "lan0", "vrid": 9, "version": 3, "family": "ipv6", "auth_type": "none", "vips": ["192.168.56.251/24"]}]},
        INV,
    ),
)
expect_error(
    "vrrp on enslaved port rejected",
    lambda: ifc.normalize_state(
        {
            **base_state(),
            "vrrp": [{"name": "slavevrrp", "interface": "dmz0", "vrid": 9, "version": 3, "family": "ipv4", "auth_type": "none", "vips": ["192.168.88.250/24"]}],
        },
        INV,
    ),
)
expect_error(
    "vrrp duplicate vrid rejected",
    lambda: ifc.normalize_state(
        {
            **base_state(),
            "vrrp": [
                {"name": "a", "interface": "lan0", "vrid": 9, "version": 3, "family": "ipv4", "auth_type": "none", "vips": ["192.168.56.251/24"]},
                {"name": "b", "interface": "lan0", "vrid": 9, "version": 3, "family": "ipv4", "auth_type": "none", "vips": ["192.168.56.252/24"]},
            ],
        },
        INV,
    ),
)
# VXLAN MTU default/max relative to parent
vx_default = base_state()
vx_default["interfaces"].append(
    {
        "name": "vxlan9",
        "kind": "vxlan",
        "zone": "dmz",
        "link": "lan0",
        "id": 9,
        "family": "ipv4",
        "local": "192.168.56.10",
        "remote": "192.168.56.99",
    }
)
vx_state = ifc.normalize_state(vx_default, INV)
check(
    "vxlan default MTU 1450",
    next(i for i in vx_state["interfaces"] if i["name"] == "vxlan9")["mtu"] == 1450,
)
expect_error(
    "vxlan MTU > parent - 50 rejected",
    with_extra([
        {
            "name": "vxlan9", "kind": "vxlan", "zone": "dmz", "link": "lan0", "id": 9,
            "family": "ipv4", "local": "192.168.56.10", "remote": "192.168.56.99", "mtu": 1500,
        }
    ]),
)
expect_error(
    "vxlan ipv6 family local mismatch rejected",
    with_extra([{"name": "vx9", "kind": "vxlan", "zone": "dmz", "link": "lan0", "id": 9, "family": "ipv6", "local": "192.168.56.10", "remote": "192.168.56.11"}]),
)

print()
if failures:
    print("FAILURES:", ", ".join(failures))
    raise SystemExit(1)
print("All Phase 2 unit tests passed.")
