"""Phase 3 unit tests: firewall address lists, forward filter rules and NAT lists.

Run on the VM (or any Python with the app modules available):
  /opt/scutarius/venv/bin/python tests/phase3_unit.py
It never touches the live system configuration.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))

import rules  # noqa: E402

failures: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    if condition:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


def expect_rule_error(name: str, fn) -> None:
    try:
        fn()
    except rules.RuleError as exc:
        check(name, True, str(exc))
    else:
        check(name, False, "kein RuleError")


CFG = {
    "wan_if": "wan0",
    "lan_if": "lan0",
    "lan_net": "192.168.56.0/24",
    "wg_net": "10.10.0.0/24",
    "wg_port": 51820,
    "ipsec_pool": "10.20.0.0/24",
    "gui_port": 8443,
}
STATE = {
    "adopted": True,
    "zones": {
        "wan": {"label": "WAN", "color": "#f87171", "outbound": False, "management": False},
        "lan": {"label": "LAN", "color": "#34d399", "outbound": True, "management": True},
    },
    "interfaces": [
        {"name": "wan0", "kind": "physical", "zone": "wan", "dhcp4": True, "addresses": []},
        {
            "name": "lan0",
            "kind": "physical",
            "zone": "lan",
            "dhcp4": False,
            "addresses": ["192.168.56.10/24"],
            "dhcp_server": {"enabled": False},
            "dns": {"enabled": False},
        },
    ],
    "vrrp": [],
}

# Address list normalization/collapse
lists_raw = {
    "lists": [
        {
            "name": "admin_net",
            "family": "ipv4",
            "entries": "192.168.56.0/25, 192.168.56.128/25, 10.0.0.0/24, 192.168.56.10",
            "description": "Admin <Netz>",
        },
        {"name": "v6_net", "family": "ipv6", "entries": ["fd00:88::10", "fd00:88::/64"]},
    ]
}
lists = rules.normalize_address_lists(lists_raw)
check(
    "address list entries collapsed/canonical",
    lists[0]["entries"] == ["10.0.0.0/24", "192.168.56.0/24"]
    and lists[1]["entries"] == ["fd00:88::/64"],
    str(lists),
)
check("address list description sanitized", lists[0]["description"] == "Admin Netz", lists[0]["description"])
list_index = rules.address_lists_index(lists)

expect_rule_error(
    "duplicate address list rejected",
    lambda: rules.normalize_address_lists(
        [{"name": "a", "family": "ipv4", "entries": ["10.0.0.1"]}, {"name": "a", "family": "ipv4", "entries": ["10.0.0.2"]}]
    ),
)
expect_rule_error(
    "address list wrong family entry rejected",
    lambda: rules.normalize_address_list({"name": "a", "family": "ipv4", "entries": ["fd00::1"]}),
)
expect_rule_error(
    "empty address list rejected",
    lambda: rules.normalize_address_list({"name": "a", "family": "ipv4", "entries": ""}),
)
expect_rule_error(
    "invalid address list name rejected",
    lambda: rules.normalize_address_list({"name": "bad-name", "family": "ipv4", "entries": ["10.0.0.1"]}),
)

# Filter rule normalization and rendering
rule_forward = rules.normalize_filter_rule(
    {
        "id": "r1",
        "chain": "forward",
        "action": "accept",
        "proto": "tcp",
        "source_list": "admin_net",
        "dest": "10.0.0.0/8",
        "dport": "443",
        "iif": "lan0",
        "oif": "wan0",
        "ct_state": ["new"],
        "log": True,
        "desc": "Admin HTTPS",
        "enabled": True,
    },
    ["custom1"],
    list_index,
)
check(
    "forward filter rule normalized",
    rule_forward["chain"] == "forward"
    and rule_forward["source_list"] == "admin_net"
    and rule_forward["ct_state"] == ["new"]
    and rule_forward["log"] is True,
)
rule_v6 = rules.normalize_filter_rule(
    {
        "id": "r2",
        "chain": "input",
        "action": "accept",
        "proto": "tcp",
        "source_list": "v6_net",
        "dport": "22",
        "desc": "IPv6 SSH",
    },
    [],
    list_index,
)
custom_rule = rules.normalize_filter_rule(
    {"id": "r3", "chain": "forward", "action": "jump", "target": "custom1"},
    ["custom1"],
    list_index,
)
chains = ["custom1"]
rules_list = [rule_forward, rule_v6, custom_rule]
filter_out = rules.render_filter_rules(rules_list, chains, list_index)
check(
    "forward filter render includes matches/log",
    "iifname \"lan0\" oifname \"wan0\" ct state { new } ip saddr @al_admin_net "
    "ip daddr 10.0.0.0/8 tcp dport 443 log prefix \"scutarius:RULE:accept:Admin HTTPS \" accept comment \"Admin HTTPS\""
    in filter_out["forward"],
    filter_out["forward"],
)
check(
    "IPv6 list rule renders ip6 saddr",
    "ip6 saddr @al_v6_net tcp dport 22 accept comment \"IPv6 SSH\"" in filter_out["input"],
    filter_out["input"],
)
check("jump from forward to custom chain", "jump custom1" in filter_out["forward"])
check("custom chain block generated", "chain custom1 {" in filter_out["custom"])

rule_ospf = rules.normalize_filter_rule(
    {
        "id": "r4",
        "chain": "input",
        "action": "accept",
        "proto": "ospf",
        "source": "192.168.56.0/24",
        "iif": "lan0",
        "desc": "OSPF LAN",
    },
    [],
    list_index,
)
ospf_out = rules.render_filter_rules([rule_ospf], [])["input"]
check(
    "OSPF filter rule renders IP protocol 89",
    'iifname "lan0" ip saddr 192.168.56.0/24 meta l4proto 89 accept comment "OSPF LAN"' in ospf_out,
    ospf_out,
)
rule_ospf6 = rules.normalize_filter_rule(
    {"id": "r5", "chain": "input", "action": "accept", "proto": "ospf", "source": "fd00:88::/64"},
    [],
    list_index,
)
check(
    "OSPFv3 filter rule renders IP protocol 89",
    "ip6 saddr fd00:88::/64 meta l4proto 89 accept" in rules.render_filter_rules([rule_ospf6], [])["input"],
)
expect_rule_error(
    "OSPF rule rejects TCP/UDP ports",
    lambda: rules.normalize_filter_rule(
        {"chain": "input", "action": "accept", "proto": "ospf", "dport": "89"}, [], list_index
    ),
)

# Rule order preservation (used by drag-and-drop reorder)
order_a = rules.normalize_filter_rule(
    {"id": "oa", "chain": "input", "action": "accept", "proto": "tcp", "dport": "1111", "desc": "first"},
    [],
)
order_b = rules.normalize_filter_rule(
    {"id": "ob", "chain": "input", "action": "accept", "proto": "tcp", "dport": "2222", "desc": "second"},
    [],
)
out_ab = rules.render_filter_rules([order_a, order_b], [])["input"]
out_ba = rules.render_filter_rules([order_b, order_a], [])["input"]
check(
    "filter rule order follows state",
    out_ab.index("first") < out_ab.index("second")
    and out_ba.index("second") < out_ba.index("first"),
)
nat_a = rules.normalize_srcnat(
    {"id": "na", "action": "masquerade", "source": "192.0.2.0/24", "desc": "NAT first"}
)
nat_b = rules.normalize_srcnat(
    {"id": "nb", "action": "masquerade", "source": "198.51.100.0/24", "desc": "NAT second"}
)
nat_order = rules.render_nat_rules({"srcnat": [nat_b, nat_a], "dstnat": []}, "wan0", {})["srcnat"]
check(
    "srcnat order follows state",
    nat_order.index("198.51.100.0/24") < nat_order.index("192.0.2.0/24"),
)

expect_rule_error(
    "unknown address list reference rejected",
    lambda: rules.normalize_filter_rule(
        {"chain": "forward", "action": "accept", "source_list": "missing"}, [], list_index
    ),
)
expect_rule_error(
    "CIDR and list together rejected",
    lambda: rules.normalize_filter_rule(
        {"chain": "forward", "source": "10.0.0.0/8", "source_list": "admin_net"}, [], list_index
    ),
)
expect_rule_error(
    "mixed source/destination family rejected",
    lambda: rules.normalize_filter_rule(
        {"chain": "forward", "source_list": "admin_net", "dest_list": "v6_net"}, [], list_index
    ),
)
expect_rule_error(
    "ICMP with IPv6 list rejected",
    lambda: rules.normalize_filter_rule(
        {"chain": "input", "proto": "icmp", "source_list": "v6_net"}, [], list_index
    ),
)
expect_rule_error(
    "invalid ct_state rejected",
    lambda: rules.normalize_filter_rule(
        {"chain": "forward", "ct_state": ["bogus"]}, [], list_index
    ),
)
expect_rule_error(
    "invalid interface match rejected",
    lambda: rules.normalize_filter_rule(
        {"chain": "forward", "iif": "LAN0!"}, [], list_index
    ),
)

# NAT with address lists
srcnat = rules.normalize_srcnat(
    {
        "id": "n1",
        "action": "masquerade",
        "oif": "wan0",
        "source_list": "admin_net",
        "dest": "10.0.0.0/8",
        "desc": "NAT admin",
    },
    list_index,
)
dstnat = rules.normalize_dstnat(
    {
        "id": "n2",
        "proto": "tcp",
        "iif": "wan0",
        "source_list": "admin_net",
        "ext_port": "8443",
        "int_ip": "192.168.56.50",
        "int_port": "8443",
        "desc": "Admin GUI",
    },
    "wan0",
    list_index,
)
nat_out = rules.render_nat_rules({"srcnat": [srcnat], "dstnat": [dstnat]}, "wan0", list_index)
check(
    "srcnat list rendered",
    'oifname "wan0" ip saddr @al_admin_net ip daddr 10.0.0.0/8 masquerade' in nat_out["srcnat"],
    nat_out["srcnat"],
)
check(
    "dstnat source list rendered",
    'iifname "wan0" ip saddr @al_admin_net tcp dport 8443 dnat to 192.168.56.50:8443' in nat_out["dstnat"],
    nat_out["dstnat"],
)
check(
    "dstnat forward accept includes source list",
    'iifname "wan0" ip saddr @al_admin_net ip daddr 192.168.56.50 tcp dport 8443 accept' in nat_out["forward"],
    nat_out["forward"],
)
expect_rule_error(
    "IPv6 list rejected in NAT",
    lambda: rules.normalize_srcnat(
        {"action": "masquerade", "source_list": "v6_net"}, list_index
    ),
)
expect_rule_error(
    "srcnat CIDR and list together rejected",
    lambda: rules.normalize_srcnat(
        {"action": "masquerade", "source": "10.0.0.0/8", "source_list": "admin_net"}, list_index
    ),
)
expect_rule_error(
    "dstnat CIDR and source list together rejected",
    lambda: rules.normalize_dstnat(
        {
            "proto": "tcp",
            "source": "10.0.0.0/8",
            "source_list": "admin_net",
            "ext_port": "80",
            "int_ip": "10.0.0.5",
            "int_port": "80",
        },
        "wan0",
        list_index,
    ),
)

# Full ruleset in zone mode
fw_text = rules.render_firewall(
    CFG,
    [],
    [],
    STATE,
    rules.default_filter_rules(["wan0"]) + [rule_forward, rule_v6, custom_rule],
    chains,
    {"srcnat": [srcnat], "dstnat": [dstnat]},
    {"enabled": False, "port": 443, "network": "10.30.0.0/24"},
    [],
    None,
    lists,
)
check("ruleset contains fw IPv4 set", "set al_admin_net {\n        type ipv4_addr\n        flags interval\n        elements = { 10.0.0.0/24, 192.168.56.0/24 }" in fw_text)
check("ruleset contains fw IPv6 set", "set al_v6_net {\n        type ipv6_addr" in fw_text)
conditional = fw_text.split("chain forward {", 1)[1]
check(
    "user forward rules run before established accept",
    conditional.index("# --- user filter rules (chain forward) ---")
    < conditional.index("ct state { established, related } accept")
    < conditional.index("OpenConnect group filters"),
)
nat_table = fw_text.split("table ip nat {", 1)[1]
check(
    "nat table has IPv4 address list set",
    "set al_admin_net {" in nat_table and "type ipv4_addr" in nat_table,
)
check("nat table omits IPv6 lists", "al_v6_net" not in nat_table)
check(
    "nat postrouting references set",
    "oifname \"wan0\" ip saddr @al_admin_net ip daddr 10.0.0.0/8 masquerade" in nat_table,
)

expect_rule_error(
    "jump cycle still detected",
    lambda: rules.render_firewall(
        CFG,
        [],
        [],
        STATE,
        [
            {"id": "a", "chain": "custom1", "action": "jump", "target": "custom2"},
            {"id": "b", "chain": "custom2", "action": "jump", "target": "custom1"},
        ],
        ["custom1", "custom2"],
        {"srcnat": [], "dstnat": []},
    ),
)

print()
if failures:
    print("FAILURES:", ", ".join(failures))
    raise SystemExit(1)
print("All Phase 3 unit tests passed.")
