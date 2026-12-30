"""Phase 34 unit tests: IPv6 support for OpenConnect (pools, routes, DNS, filters, NAT66)."""

from __future__ import annotations

import copy
import sys
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))
import openconnect as oc  # noqa: E402
import rules  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def expect_error(name: str, fn, exc=oc.OpenConnectError) -> None:
    try:
        fn()
    except exc as error:
        check(name, True, str(error))
    except Exception as error:  # noqa: BLE001
        check(name, False, f"{type(error).__name__}: {error}")
    else:
        check(name, False, "kein Fehler")


# ------------------------------------------------------------------ settings
defaults = oc.default_settings()
check("default settings keep IPv6 disabled", defaults["ipv6_network"] == "")
normalized_default = oc.normalize_settings({})
check("legacy settings without ipv6_network stay valid", normalized_default["ipv6_network"] == "")
settings6 = oc.normalize_settings(
    {
        "ipv6_network": " fd30::/48 ",
        "dns": ["1.1.1.1", "2606:4700:4700::1111"],
    }
)
check(
    "global IPv6 ULA network and IPv6 DNS normalize",
    settings6["ipv6_network"] == "fd30::/48"
    and settings6["dns"] == ["1.1.1.1", "2606:4700:4700::1111"],
    str(settings6),
)
check(
    "global /56 and /64 ULA networks accepted",
    oc.normalize_settings({"ipv6_network": "fd30:0:0::/56"})["ipv6_network"]
    == "fd30::/56"
    and oc.normalize_settings({"ipv6_network": "fd30:0:0:1::/64"})["ipv6_network"]
    == "fd30:0:0:1::/64",
)
for bad in ("2001:db8::/48", "10.30.0.0/24", "fd30::/47", "fd30::/65", "not-a-net"):
    expect_error(
        f"invalid global IPv6 network rejected: {bad}",
        lambda bad=bad: oc.normalize_settings({"ipv6_network": bad}),
    )

# -------------------------------------------------------------------- groups
base = oc.default_group(True, "10.30.0.0/24")
check("default group has empty IPv6 pool", base["ipv6_network"] == "")
auto_default = oc.default_group(True, "10.30.0.0/24", "fd30::/48")
check("default group gets IPv6 pool from global network", auto_default["ipv6_network"] == "fd30::/64")
check(
    "suggest_group_ipv6_network skips used /64 pools",
    oc.suggest_group_ipv6_network("fd30::/48", ["fd30::/64", "fd30:0:0:1::/64"])
    == "fd30:0:0:2::/64",
)
check(
    "suggest_group_ipv6_network identifies /64 global",
    oc.suggest_group_ipv6_network("fd30:0:0:1::/64", []) == "fd30:0:0:1::/64",
)
check(
    "suggest_group_ipv6_network returns empty for invalid/non-IPv6 input",
    oc.suggest_group_ipv6_network("10.0.0.0/24", []) == ""
    and oc.suggest_group_ipv6_network("", []) == "",
)

group_v6 = oc.normalize_group(
    {
        "id": "v6",
        "label": "IPv6",
        "network": "10.30.0.32/28",
        "ipv6_network": "fd30:0:0:9::/64",
        "routes": "192.168.56.0/24, fd00:1::/64, 2001:db8:2::/64",
        "no_routes": "fd00:1::/65, 192.168.56.128/25",
        "dns": "192.168.88.1, 2606:4700:4700::1111",
        "filter_rules": [
            {"action": "accept", "proto": "tcp", "dest": "fd00:1::/64", "dport": "443"},
            {"action": "accept", "proto": "icmpv6"},
            {"action": "drop", "proto": "icmp", "dest": "192.168.88.0/24"},
        ],
    }
)
check(
    "group accepts IPv6 pool, IPv6 routes/no-routes/DNS",
    group_v6["ipv6_network"] == "fd30:0:0:9::/64"
    and group_v6["routes"] == ["192.168.56.0/24", "fd00:1::/64", "2001:db8:2::/64"]
    and group_v6["no_routes"] == ["fd00:1::/65", "192.168.56.128/25"]
    and group_v6["dns"] == ["192.168.88.1", "2606:4700:4700::1111"],
    str(group_v6),
)
check(
    "group filter accepts IPv6 destination and icmpv6",
    group_v6["filter_rules"][0]["dest"] == "fd00:1::/64"
    and group_v6["filter_rules"][1]["proto"] == "icmpv6",
)
for bad in ("2001:db8::/48", "10.30.0.0/28", "fd30::/47", "fd30::/113", "fd30::"):
    expect_error(
        f"invalid group IPv6 pool rejected: {bad}",
        lambda bad=bad: oc.normalize_group({"id": "x", "network": "10.30.0.0/28", "ipv6_network": bad}),
    )
expect_error(
    "group rejects 'default' keyword as explicit route",
    lambda: oc.normalize_group(
        {"id": "x", "network": "10.30.0.0/28", "routes": "default"}
    ),
)
expect_error(
    "filter rule rejects icmp with IPv6 destination",
    lambda: oc.normalize_group_filter_rule({"proto": "icmp", "dest": "fd00:1::/64"}),
)
expect_error(
    "filter rule rejects icmpv6 with IPv4 destination",
    lambda: oc.normalize_group_filter_rule({"proto": "icmpv6", "dest": "192.168.88.0/24"}),
)
expect_error(
    "filter rule rejects unknown protocol",
    lambda: oc.normalize_group_filter_rule({"proto": "gre"}),
)
expect_error(
    "filter rule rejects ports with icmpv6",
    lambda: oc.normalize_group_filter_rule({"proto": "icmpv6", "dport": "443"}),
)

raw_three = {
    "groups": [
        {"id": "default", "label": "Standard", "network": "10.30.0.0/28"},
        {"id": "g2", "label": "G2", "network": "10.30.0.16/28"},
        {"id": "g3", "label": "G3", "network": "10.30.0.32/28", "ipv6_network": "fd30:0:0:5::/64"},
    ]
}
old_state = oc.normalize_groups_state(raw_three)
check(
    "legacy groups without ipv6_network remain IPv4-only",
    all(g["ipv6_network"] == "" for g in old_state["groups"][:2])
    and old_state["groups"][2]["ipv6_network"] == "fd30:0:0:5::/64",
)
state6 = oc.normalize_groups_state(raw_three, "fd30::/48")
check(
    "global IPv6 auto-assigns distinct /64 pools while keeping explicit pool",
    [g["ipv6_network"] for g in state6["groups"]]
    == ["fd30::/64", "fd30:0:0:1::/64", "fd30:0:0:5::/64"],
    str([g["ipv6_network"] for g in state6["groups"]]),
)
skip_state = oc.normalize_groups_state(
    {
        "groups": [
            {"id": "default", "network": "10.30.0.0/28", "ipv6_network": "fd30::/64"},
            {"id": "g2", "network": "10.30.0.16/28"},
        ]
    },
    "fd30::/48",
)
check(
    "auto-assigned pools skip explicit overlapping pool",
    [g["ipv6_network"] for g in skip_state["groups"]] == ["fd30::/64", "fd30:0:0:1::/64"],
    str([g["ipv6_network"] for g in skip_state["groups"]]),
)
expect_error(
    "group IPv6 pool outside global network rejected",
    lambda: oc.normalize_groups_state(
        {"groups": [{"id": "default", "network": "10.30.0.0/28", "ipv6_network": "fd31::/64"}]},
        "fd30::/48",
    ),
)
expect_error(
    "overlapping group IPv6 pools rejected",
    lambda: oc.normalize_groups_state(
        {
            "groups": [
                {"id": "default", "network": "10.30.0.0/28", "ipv6_network": "fd30:0:0:1::/64"},
                {"id": "g2", "network": "10.30.0.16/28", "ipv6_network": "fd30:0:0:1::/64"},
            ]
        },
        "fd30::/48",
    ),
)
expect_error(
    "global /64 cannot auto-assign two groups",
    lambda: oc.normalize_groups_state(
        {
            "groups": [
                {"id": "default", "network": "10.30.0.0/28"},
                {"id": "g2", "network": "10.30.0.16/28"},
            ]
        },
        "fd30:0:0:1::/64",
    ),
)
expect_error(
    "IPv6 filter rule without IPv6 pool/global rejected",
    lambda: oc.normalize_groups_state(
        {
            "groups": [
                {
                    "id": "default",
                    "network": "10.30.0.0/28",
                    "filter_rules": [{"action": "accept", "proto": "icmpv6"}],
                }
            ]
        }
    ),
)
state_rule_auto = oc.normalize_groups_state(
    {
        "groups": [
            {
                "id": "default",
                "network": "10.30.0.0/28",
                "filter_rules": [{"action": "accept", "proto": "icmpv6"}],
            }
        ]
    },
    "fd30::/48",
)
check(
    "IPv6 filter rule works with auto-assigned group pool",
    state_rule_auto["groups"][0]["ipv6_network"] == "fd30::/64"
    and state_rule_auto["groups"][0]["filter_rules"][0]["proto"] == "icmpv6",
)

# ------------------------------------------------------------------ render
main_cfg_off = oc.render_config(oc.normalize_settings({"dns": ["1.1.1.1"]}), ["default"])
main_cfg_on = oc.render_config(settings6, ["default", "fd00:1::/64"])
check(
    "ocserv main config omits IPv6 lines when disabled",
    "ipv6-network" not in main_cfg_off and "ipv6-subnet-prefix" not in main_cfg_off,
)
check(
    "ocserv main config renders global ipv6-network and /128 client subnet",
    "ipv6-network = fd30::/48" in main_cfg_on
    and "ipv6-subnet-prefix = 128" in main_cfg_on
    and "route = fd00:1::/64" in main_cfg_on
    and "dns = 2606:4700:4700::1111" in main_cfg_on,
    main_cfg_on,
)
group_cfg_on = oc.render_group_config(group_v6, group_v6["routes"])
check(
    "group config renders IPv6 pool, prefix, routes, no-routes and DNS",
    "ipv6-network = fd30:0:0:9::/64" in group_cfg_on
    and "ipv6-subnet-prefix = 128" in group_cfg_on
    and "route = fd00:1::/64" in group_cfg_on
    and "no-route = fd00:1::/65" in group_cfg_on
    and "dns = 2606:4700:4700::1111" in group_cfg_on,
    group_cfg_on,
)
group_cfg_off = oc.render_group_config(group_v6, group_v6["routes"], ipv6_enabled=False)
check(
    "group config omits all IPv6 lines when global IPv6 is off",
    "ipv6-network" not in group_cfg_off
    and "ipv6-subnet-prefix" not in group_cfg_off
    and "fd00:1::/64" not in group_cfg_off
    and "2606:4700:4700::1111" not in group_cfg_off
    and "route = 192.168.56.0/24" in group_cfg_off,
    group_cfg_off,
)

# ----------------------------------------------------------------- firewall
CFG = {
    "wan_if": "wan0",
    "lan_if": "lan0",
    "lan_net": "192.168.56.0/24",
    "wg_net": "10.10.0.0/24",
    "wg_port": 51820,
    "ipsec_pool": "10.20.0.0/24",
}
ZONES = {
    "adopted": True,
    "zones": {
        "wan": {"outbound": False, "management": False},
        "lan": {"outbound": True, "management": True},
    },
    "interfaces": [
        {"name": "wan0", "zone": "wan", "kind": "ethernet"},
        {"name": "lan0", "zone": "lan", "kind": "ethernet"},
    ],
}
OC_V6 = {
    "enabled": True,
    "port": 443,
    "network": "10.30.0.0/24",
    "ipv6_network": "fd30::/48",
}
GROUPS_V6 = [
    {
        "id": "default",
        "network": "10.30.0.0/28",
        "ipv6_network": "fd30::/64",
        "filter_default": "deny",
        "filter_rules": [
            {"id": "a", "action": "accept", "proto": "tcp", "dest": "fd00:1::/64", "dport": "443", "desc": "v6 web", "enabled": True},
            {"id": "b", "action": "accept", "proto": "any", "dest": "", "dport": "", "desc": "all", "enabled": True},
            {"id": "c", "action": "drop", "proto": "icmp", "dest": "", "dport": "", "desc": "v4 ping", "enabled": True},
            {"id": "d", "action": "accept", "proto": "icmpv6", "dest": "", "dport": "", "desc": "v6 ping", "enabled": True},
            {"id": "e", "action": "drop", "proto": "udp", "dest": "192.168.88.0/24", "dport": "53", "desc": "v4 dns", "enabled": True},
        ],
    }
]
legacy_v6 = rules.render_firewall(CFG, [], [], None, [], [], {}, ocserv=OC_V6, vpn_groups=GROUPS_V6)
zones_v6 = rules.render_firewall(CFG, [], [], copy.deepcopy(ZONES), [], [], {}, ocserv=OC_V6, vpn_groups=GROUPS_V6)
for label, text in (("legacy", legacy_v6), ("zones", zones_v6)):
    check(
        f"{label} firewall renders IPv6 group filters for matching and generic rules",
        'iifname "vpns*" ip6 saddr fd30::/64 ip6 daddr fd00:1::/64 tcp dport 443 accept comment "vpn-group default: v6 web"' in text
        and 'iifname "vpns*" ip6 saddr fd30::/64 ip6 nexthdr ipv6-icmp accept comment "vpn-group default: v6 ping"' in text
        and 'iifname "vpns*" ip saddr 10.30.0.0/28 ip daddr 192.168.88.0/24 udp dport 53 drop comment "vpn-group default: v4 dns"' in text
        and 'iifname "vpns*" ip saddr 10.30.0.0/28 accept comment "vpn-group default: all"' in text
        and 'iifname "vpns*" ip6 saddr fd30::/64 accept comment "vpn-group default: all"' in text
        and 'iifname "vpns*" ip saddr 10.30.0.0/28 drop comment "vpn-group default: default deny"' in text
        and 'iifname "vpns*" ip6 saddr fd30::/64 drop comment "vpn-group default: default deny"' in text
        and "ip6 daddr fd00:1::/64" in text
        and "ip6 nexthdr ipv6-icmp" in text,
        text[text.find("OpenConnect group filters"):text.find("OpenConnect group filters") + 2200],
    )
    check(
        f"{label} firewall renders IPv6 NAT66 masquerade for OpenConnect pool",
        "add table ip6 nat" in text
        and "delete table ip6 nat" in text
        and "table ip6 nat {" in text
        and 'oifname "wan0" ip6 saddr fd30::/48 masquerade comment "openconnect ipv6 nat"' in text,
        text[-800:],
    )
    check(
        f"{label} firewall keeps IPv6 forwarding/SSH rules for vpns*",
        'iifname "vpns*" tcp dport 22 accept' in text
        and 'iifname "vpns*" oifname "wan0" accept' in text
        and 'iifname "vpns*" oifname "lan0" accept' in text,
    )

oc_off = dict(OC_V6, ipv6_network="")
group_stored_v6 = copy.deepcopy(GROUPS_V6)
legacy_off = rules.render_firewall(CFG, [], [], None, [], [], {}, ocserv=oc_off, vpn_groups=group_stored_v6)
zones_off = rules.render_firewall(CFG, [], [], copy.deepcopy(ZONES), [], [], {}, ocserv=oc_off, vpn_groups=group_stored_v6)
for label, text in (("legacy", legacy_off), ("zones", zones_off)):
    check(
        f"{label} firewall disables IPv6 filters/NAT66 when OpenConnect IPv6 is off",
        "ip6 saddr fd30" not in text
        and "ip6 nexthdr ipv6-icmp accept comment" not in text
        and "table ip6 nat" not in text
        and 'iifname "vpns*" ip saddr 10.30.0.0/28 accept comment "vpn-group default: all"' in text
        and 'iifname "vpns*" ip saddr 10.30.0.0/28 drop comment "vpn-group default: default deny"' in text,
        text[:1200],
    )

expect_error(
    "firewall rejects IPv6-specific rule for group without IPv6 pool",
    lambda: rules.render_firewall(
        CFG,
        [],
        [],
        None,
        [],
        [],
        {},
        ocserv=OC_V6,
        vpn_groups=[
            {
                "id": "default",
                "network": "10.30.0.0/28",
                "filter_rules": [{"action": "accept", "proto": "icmpv6", "enabled": True}],
            }
        ],
    ),
    rules.RuleError,
)
expect_error(
    "firewall rejects invalid IPv6 pool",
    lambda: rules.render_firewall(
        CFG,
        [],
        [],
        None,
        [],
        [],
        {},
        ocserv=OC_V6,
        vpn_groups=[
            {
                "id": "default",
                "network": "10.30.0.0/28",
                "ipv6_network": "not-v6",
                "filter_rules": [],
            }
        ],
    ),
    rules.RuleError,
)

legacy_no_v6 = rules.render_firewall(CFG, [], [], None, [], [], {})
check(
    "legacy cfg without IPv6 fields renders unchanged IPv4 firewall",
    "table ip6 nat" not in legacy_no_v6
    and "ip6 saddr fd30" not in legacy_no_v6
    and 'oifname "wan0" ip saddr { 192.168.56.0/24, 10.10.0.0/24 } masquerade' in legacy_no_v6
    and "10.20.0.0/24" not in legacy_no_v6,
)

# --------------------------------------------------------- web/ui/provision
main_text = (repo / "webgui" / "app" / "main.py").read_text(encoding="utf-8")
root_text = (repo / "webgui" / "app" / "roothelper.py").read_text(encoding="utf-8")
template = (repo / "webgui" / "app" / "templates" / "openconnect.html").read_text(encoding="utf-8")
install_text = (repo / "provision" / "install.sh").read_text(encoding="utf-8")
readme_de = (repo / "README.md").read_text(encoding="utf-8")
readme_en = (repo / "README.en.md").read_text(encoding="utf-8")
operations_text = (repo / "docs" / "OPERATIONS.md").read_text(encoding="utf-8")
architecture_text = (repo / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")
capabilities_text = (repo / "docs" / "CAPABILITIES.md").read_text(encoding="utf-8")
wiki_de = (repo / "wiki" / "OpenConnect-DE.md").read_text(encoding="utf-8")
wiki_en = (repo / "wiki" / "OpenConnect-EN.md").read_text(encoding="utf-8")
check(
    "main.py accepts and validates ipv6_network in settings and groups",
    '"ipv6_network": str(form.get("ipv6_network", "")).strip()' in main_text
    and 'normalize_groups_state(raw_groups, settings.get("ipv6_network", ""))' in main_text
    and "suggest_group_ipv6_network" in main_text
    and "IPv6-Pool erfordert ein globales IPv6-Netz" in main_text
    and "Kein freier IPv6-Pool (/64)" in main_text,
)
check(
    "roothelper validates and renders OpenConnect IPv6",
    'normalize_groups_state(raw, settings.get("ipv6_network", ""))' in root_text
    and "def _internal_networks(cfg: dict, version: int = 4)" in root_text
    and "def _group_routes(group: dict, cfg: dict, ipv6_enabled: bool = True)" in root_text
    and "ipv6_enabled=ipv6_enabled" in root_text
    and "OpenConnect-IPv6-Netz" in root_text
    and '"ipv6_network": settings.get("ipv6_network", "")' in root_text,
)
check(
    "openconnect template exposes IPv6 global/group pools, routes, DNS and icmpv6 filter",
    'name="ipv6_network"' in template
    and 'value="{{ settings.ipv6_network }}"' in template
    and 'value="{{ edit_group.ipv6_network if edit_group else \'\' }}"' in template
    and 'placeholder="{{ (\'z. B. \' ~ suggested_ipv6_network)' in template
    and '<option value="icmpv6">' in template
    and "IPv4-/IPv6-CIDR" in template
    and "IPv4 und/oder IPv6" in template
    and "NAT66" in template,
)
check(
    "installer fresh defaults include empty ipv6_network for OpenConnect and group",
    '"ipv6_network": "",' in install_text
    and '"network": "10.30.0.0/24",\n            "ipv6_network": "",' in install_text
    and '"network": default_pool,\n                    "ipv6_network": "",' in install_text,
)
readme_de = (repo / "README.md").read_text(encoding="utf-8")
readme_en = (repo / "README.en.md").read_text(encoding="utf-8")
operations_text = (repo / "docs" / "OPERATIONS.md").read_text(encoding="utf-8")
architecture_text = (repo / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")
capabilities_text = (repo / "docs" / "CAPABILITIES.md").read_text(encoding="utf-8")
wiki_de = (repo / "wiki" / "OpenConnect-DE.md").read_text(encoding="utf-8")
wiki_en = (repo / "wiki" / "OpenConnect-EN.md").read_text(encoding="utf-8")
check(
    "README, docs and wiki document OpenConnect IPv6, NAT66 and ICMPv6",
    "automatische /64 pro Gruppe" in readme_de
    and "IPv6 routes/DNS/filters incl. ICMPv6 and NAT66" in readme_en
    and "Phase 34 - OpenConnect mit IPv6" in operations_text
    and "table ip6 nat" in operations_text
    and "## OpenConnect mit IPv6 (Phase 34)" in architecture_text
    and "## Phase 34 - OpenConnect mit IPv6" in capabilities_text
    and "## IPv6" in wiki_de
    and "icmpv6" in wiki_de
    and "## IPv6" in wiki_en
    and "NAT66" in wiki_en
    and "openconnect-group.png" in wiki_de
    and "openconnect-group.png" in wiki_en,
)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 34 unit tests passed.")
