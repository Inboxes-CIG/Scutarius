"""Phase 82 unit tests: IPsec policy anti-spoofing and on-demand FRR."""

from __future__ import annotations

import copy
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import config  # noqa: E402
import i18n  # noqa: E402
import i18n_catalog  # noqa: E402
import routing  # noqa: E402
import rules  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


CFG = {
    "wan_if": "wan0",
    "lan_if": "lan0",
    "lan_net": "192.168.56.0/24",
    "wg_net": "10.10.0.0/24",
    "ipsec_pool": "10.20.0.0/24",
    "wg_port": 51820,
    "gui_port": 8443,
    "ipsec_configured": True,
}
BASE_STATE = {
    "adopted": True,
    "zones": {
        "wan": {"outbound": False, "management": False},
        "lan": {"outbound": True, "management": True},
    },
    "interfaces": [
        {"name": "wan0", "kind": "physical", "zone": "wan"},
        {"name": "lan0", "kind": "physical", "zone": "lan"},
    ],
}
POLICY_CONNS = [
    {
        "remote_ts": ["192.168.78.0/24", "fd00:78::/64"],
        "local_ts": ["192.168.56.0/24", "192.168.88.0/24", "fd00:56::/64"],
    },
    {
        "remote_ts": ["192.168.79.0/24"],
        "local_ts": ["192.168.56.0/24"],
    },
]

# ------------------------------------------------------ IPsec policy rules
legacy = rules.render_firewall(
    CFG,
    [],
    [],
    None,
    [],
    [],
    {},
    ipsec_policy_nets=["192.168.78.0/24", "192.168.79.0/24"],
    ipsec_policy_conns=POLICY_CONNS,
)
zone = rules.render_firewall(
    CFG,
    [],
    [],
    copy.deepcopy(BASE_STATE),
    [],
    [],
    {},
    ipsec_policy_nets=["192.168.78.0/24", "192.168.79.0/24"],
    ipsec_policy_conns=POLICY_CONNS,
)
for label, text in (("legacy", legacy), ("zones", zone)):
    check(
        f"{label} policy rule requires ipsec in and restricts local_ts (IPv4 set)",
        'iifname "wan0" ipsec in ip saddr 192.168.78.0/24 '
        'ip daddr { 192.168.56.0/24, 192.168.88.0/24 } accept' in text,
        text[:2500],
    )
    check(
        f"{label} policy rule pairs second connection with its own local_ts",
        'iifname "wan0" ipsec in ip saddr 192.168.79.0/24 '
        'ip daddr 192.168.56.0/24 accept' in text,
        text[:2500],
    )
    check(
        f"{label} policy IPv6 rule uses ipsec in and local IPv6 selector",
        'iifname "wan0" ipsec in ip6 saddr fd00:78::/64 '
        'ip6 daddr fd00:56::/64 accept' in text,
        text[:2500],
    )
    check(
        f"{label} no plaintext WAN spoofing rule remains",
        'iifname "wan0" ip saddr 192.168.78.0/24 accept' not in text
        and 'iifname "wan0" ip saddr 192.168.79.0/24 accept' not in text
        and 'iifname "wan0" ip6 saddr fd00:78::/64 accept' not in text
        and text.count("ipsec in ip saddr 192.168.78.0/24") == 1
        and text.count("ipsec in ip6 saddr fd00:78::/64") == 1,
        text[:2500],
    )
    check(
        f"{label} IPv4 policy remote nets remain NAT-exempt",
        "ip daddr != { 192.168.78.0/24, 192.168.79.0/24 } masquerade"
        in text
        and "10.20.0.0/24" not in text,
        text[:2500],
    )

legacy_fallback = rules.render_firewall(
    CFG, [], [], None, [], [], {}, ipsec_policy_nets=["192.168.78.0/24"]
)
check(
    "legacy policy_nets-only caller gets ipsec in rule (fail-safe default)",
    'iifname "wan0" ipsec in ip saddr 192.168.78.0/24 accept' in legacy_fallback
    and 'iifname "wan0" ip saddr 192.168.78.0/24 accept' not in legacy_fallback,
    legacy_fallback[:2000],
)
wildcard = rules.render_firewall(
    CFG,
    [],
    [],
    None,
    [],
    [],
    {},
    ipsec_policy_nets=["192.168.78.0/24"],
    ipsec_policy_conns=[
        {
            "remote_ts": ["192.168.78.0/24", "0.0.0.0/0", "bad; rule"],
            "local_ts": [],
        }
    ],
)
check(
    "Empty local_ts keeps IPsec requirement and omits destination restriction",
    'iifname "wan0" ipsec in ip saddr 192.168.78.0/24 accept' in wildcard
    and "0.0.0.0/0" not in wildcard
    and "bad; rule" not in wildcard
    and 'iifname "wan0" ip saddr 192.168.78.0/24 accept' not in wildcard,
    wildcard[:2000],
)
mismatch = rules.render_firewall(
    CFG,
    [],
    [],
    None,
    [],
    [],
    {},
    ipsec_policy_nets=[],
    ipsec_policy_conns=[
        {
            "remote_ts": ["192.168.80.0/24"],
            "local_ts": ["fd00:56::/64"],
        }
    ],
)
check(
    "Mismatched address family fails closed (no IPv4 accept without local IPv4)",
    "ipsec in ip saddr 192.168.80.0/24" not in mismatch
    and 'iifname "wan0" ip saddr 192.168.80.0/24 accept' not in mismatch,
    mismatch[:2000],
)

root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
rules_py = (APP / "rules.py").read_text(encoding="utf-8")
check(
    "root helper loads and passes policy connection pairs (including IPv6)",
    "def _ipsec_policy_conns_from_state(state: dict) -> list[dict]:" in root_py
    and root_py.count("ipsec_policy_conns=ipsec_policy_conns") >= 2
    and root_py.count("ipsec_policy_conns = _ipsec_policy_conns_from_state(ipsec_state)") >= 2
    and '"remote_ts": list(conn.get("remote_ts") or [])' in root_py
    and '"local_ts": list(conn.get("local_ts") or [])' in root_py
    and "def _ipsec_policy_accept_lines(" in rules_py
    and "ipsec in ip saddr" in rules_py
    and "ipsec in ip6 saddr" in rules_py,
)

# -------------------------------------------------------------------- FRR
default_state = routing.normalize_routing(routing.default_routing())
check(
    "FRR is not needed for default/empty routing state",
    routing.frr_needed(default_state) is False
    and routing.frr_required_daemons(default_state) == []
    and routing.frr_daemon_flags(default_state)
    == {"bgpd": False, "ospfd": False, "ospf6d": False},
)
prefix_only = routing.normalize_routing(
    {
        **routing.default_routing(),
        "prefix_lists": [
            {
                "name": "pl_only",
                "family": "ipv4",
                "entries": [
                    {"seq": 10, "action": "permit", "prefix": "10.0.0.0/8"}
                ],
            }
        ],
    }
)
check(
    "Prefix-lists / route-maps alone do not start FRR",
    routing.frr_needed(prefix_only) is False
    and routing.frr_required_daemons(prefix_only) == [],
)
static_only = routing.normalize_routing(
    {
        **routing.default_routing(),
        "static_routes": [
            {
                "id": "s82",
                "prefix": "192.0.2.0/24",
                "via": "192.168.56.1",
                "distance": 10,
            }
        ],
    }
)
check(
    "Enabled static route needs FRR without bgpd/ospfd/ospf6d (staticd always-on)",
    routing.frr_needed(static_only) is True
    and routing.frr_daemon_flags(static_only)
    == {"bgpd": False, "ospfd": False, "ospf6d": False}
    and routing.frr_required_daemons(static_only) == ["staticd"],
)
static_disabled = routing.normalize_routing(
    {
        **routing.default_routing(),
        "static_routes": [
            {
                "id": "s82",
                "prefix": "192.0.2.0/24",
                "via": "192.168.56.1",
                "distance": 10,
                "enabled": False,
            }
        ],
    }
)
check(
    "Disabled static route does not start FRR",
    routing.frr_needed(static_disabled) is False,
)
bgp_only = routing.normalize_routing(
    {
        **routing.default_routing(),
        "bgp": {"enabled": True, "asn": 65001},
    }
)
check(
    "BGP requires bgpd plus always-on staticd (no ospfd/ospf6d)",
    routing.frr_required_daemons(bgp_only) == ["bgpd", "staticd"],
)
bgp_redist_static = routing.normalize_routing(
    {
        **routing.default_routing(),
        "bgp": {
            "enabled": True,
            "asn": 65001,
            "redistribute": [
                {"id": "r82", "source": "static", "family": "ipv4"}
            ],
        },
    }
)
check(
    "BGP redistribute static keeps bgpd plus always-on staticd",
    routing.frr_required_daemons(bgp_redist_static) == ["bgpd", "staticd"],
)
ospf_state = routing.normalize_routing(
    {
        **routing.default_routing(),
        "ospf": {"enabled": True, "router_id": "192.168.56.10"},
    }
)
check(
    "OSPFv2 requires ospfd plus always-on staticd",
    routing.frr_required_daemons(ospf_state) == ["ospfd", "staticd"],
)
ospf6_state = routing.normalize_routing(
    {
        **routing.default_routing(),
        "ospf6": {"enabled": True, "router_id": "192.168.56.10"},
    }
)
check(
    "OSPFv3 requires ospf6d plus always-on staticd",
    routing.frr_required_daemons(ospf6_state) == ["ospf6d", "staticd"],
)
disabled_redist = routing.normalize_routing(
    {
        **routing.default_routing(),
        "bgp": {
            "enabled": False,
            "asn": 65001,
            "redistribute": [
                {
                    "id": "r82",
                    "source": "static",
                    "family": "ipv4",
                    "enabled": True,
                }
            ],
        },
    }
)
check(
    "Disabled protocol with redistribute static does not start FRR",
    routing.frr_needed(disabled_redist) is False
    and routing.frr_required_daemons(disabled_redist) == [],
)

daemons_tpl = (
    "zebra=yes\n"
    "bgpd=yes\n"
    "ospfd=yes\n"
    "ospf6d=yes\n"
    "staticd=yes\n"
    "mgmtd=yes\n"
    "watchfrr_enable=yes\n"
)
daemons_idle = routing.render_frr_daemons(daemons_tpl, default_state)
check(
    "render_frr_daemons disables managed protocol daemons and drops stale staticd switch",
    "bgpd=no\n" in daemons_idle
    and "ospfd=no\n" in daemons_idle
    and "ospf6d=no\n" in daemons_idle
    and "staticd=" not in daemons_idle
    and "zebra=yes\n" in daemons_idle
    and "mgmtd=yes\n" in daemons_idle
    and "watchfrr_enable=yes\n" in daemons_idle,
    daemons_idle,
)
daemons_static = routing.render_frr_daemons(daemons_tpl, static_only)
check(
    "render_frr_daemons keeps protocol daemons disabled for static route",
    "bgpd=no\n" in daemons_static
    and "ospfd=no\n" in daemons_static
    and "ospf6d=no\n" in daemons_static
    and "staticd=" not in daemons_static
    and routing.render_frr_daemons(daemons_static, static_only) == daemons_static,
    daemons_static,
)
daemons_missing = routing.render_frr_daemons("zebra=yes\nmgmtd=yes\n", bgp_only)
check(
    "render_frr_daemons appends missing managed daemon switches",
    "bgpd=yes\n" in daemons_missing
    and "ospfd=no\n" in daemons_missing
    and "ospf6d=no\n" in daemons_missing
    and "staticd=" not in daemons_missing
    and daemons_missing.startswith("zebra=yes\nmgmtd=yes\n"),
    daemons_missing,
)

# --------------------------------------------------------------- wiring/UI
routing_py = (APP / "routing.py").read_text(encoding="utf-8")
install_sh = (REPO / "provision" / "install.sh").read_text(encoding="utf-8")
verify_sh = (REPO / "provision" / "verify.sh").read_text(encoding="utf-8")
routing_html = (APP / "templates" / "routing.html").read_text(encoding="utf-8")
main_py = (APP / "main.py").read_text(encoding="utf-8")
check(
    "routing_apply manages FRR demand, daemon flags and stop/disable path",
    "def frr_daemon_flags(state: dict) -> dict[str, bool]:" in routing_py
    and "def frr_needed(state: dict) -> bool:" in routing_py
    and "def render_frr_daemons(template: str, state: dict) -> str:" in routing_py
    and "needed = routing.frr_needed(state)" in root_py
    and "required_daemons = routing.frr_required_daemons(state)" in root_py
    and "new_daemons = _frr_daemons_text(old_daemons, state)" in root_py
    and 'run(["systemctl", "disable", "--now", "frr"], timeout=60)' in root_py
    and '"needed": False' in root_py
    and '"daemons": required_daemons' in root_py,
)
check(
    "routing_status reports needed/daemons and skips vtysh when inactive",
    "needed = routing.frr_needed(state) if isinstance(state, dict) else False" in root_py
    and "required_daemons = (" in root_py
    and '"needed": needed' in root_py
    and '"daemons": required_daemons' in root_py
    and "if not active and key not in (\"routes_v4\", \"routes_v6\"):" in root_py,
)
check(
    "installer lets routing-apply control FRR and handles idle/needed states",
    "for daemon in bgpd ospfd ospf6d staticd; do" not in install_sh
    and "FRR_ACTIVE_DAEMONS=" in install_sh
    and "FRR deaktiviert (keine Routing-Konfiguration)" in install_sh
    and "jq -r '.needed // false'" in install_sh
    and "routing-apply" in install_sh,
)
check(
    "verify.sh validates FRR demand, required daemons and idle state",
    "routing.frr_needed(state)" in verify_sh
    and "routing.frr_required_daemons(state)" in verify_sh
    and "frr-Dienst deaktiviert (keine aktive Routing-Konfiguration)" in verify_sh
    and "FRR-Daemons bedarfsgerecht aktiv" in verify_sh
    and "frr-Dienst nicht fuer Autostart aktiviert" in verify_sh,
)
check(
    "routing UI shows inactive state as intentional and documents on-demand start",
    "live.needed" in routing_html
    and "inaktiv (keine Routing-Konfiguration)" in routing_html
    and "FRR startet automatisch, sobald statische Routen oder BGP/OSPF/OSPFv3 aktiviert sind"
    in routing_html
    and "FRR-Dienst:" in routing_html
    and "routing-status" in main_py,
)
missing_i18n = [
    (tp.name, key)
    for tp in (APP / "templates").glob("*.html")
    for key in i18n.extract_template_keys(tp.read_text(encoding="utf-8"))
    if key and key not in i18n_catalog.TEXT_EN
]
check(
    "New FRR status/help strings are translated to English",
    not missing_i18n
    and i18n_catalog.TEXT_EN.get("inaktiv (keine Routing-Konfiguration)")
    == "inactive (no routing configuration)"
    and "FRR-Dienst: §0§" in i18n_catalog.TEXT_EN,
    str(missing_i18n[:5]),
)

check(
    "product version is 0.8.51",
    config.PRODUCT_VERSION == "0.8.51",
    config.PRODUCT_VERSION,
)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 82 unit tests passed.")
