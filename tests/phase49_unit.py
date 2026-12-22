"""Phase 49 unit tests: OpenConnect group filters in input chain and DNS on vpns*."""

from __future__ import annotations

import importlib.util
import sys
import types
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

try:
    import yaml  # noqa: F401
except ModuleNotFoundError:  # local Windows dev environment without PyYAML
    _yaml = types.ModuleType("yaml")
    _yaml.safe_load = lambda text: {}
    _yaml.safe_dump = lambda data, **kwargs: ""
    _yaml.YAMLError = ValueError
    sys.modules["yaml"] = _yaml

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, APP / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def main() -> int:
    ifaces = load("interfaces")
    rules = load("rules")
    config = load("config")
    i18n = load("i18n")
    i18n_catalog = load("i18n_catalog")

    state = {
        "adopted": True,
        "zones": ifaces.default_zones(),
        "interfaces": [
            {
                "name": "br0",
                "kind": "bridge",
                "zone": "dmz",
                "members": ["lan1"],
                "addresses": ["192.168.88.1/24"],
                "dhcp_server": {"enabled": False, "start": "", "end": "", "lease": "12h"},
                "dns": {"enabled": True},
            },
            {
                "name": "lan1",
                "kind": "physical",
                "zone": "dmz",
                "addresses": [],
                "dhcp_server": {"enabled": False, "start": "", "end": "", "lease": "12h"},
                "dns": {"enabled": False},
            },
        ],
        "dns": {"upstream": ["1.1.1.1", "9.9.9.9"]},
    }
    plain, plain_active = ifaces.render_dnsmasq(state)
    vpn_text, vpn_active = ifaces.render_dnsmasq(state, include_vpn=True)
    check(
        "dnsmasq listens on vpns* only when include_vpn is enabled",
        "interface=br0\n" in plain and "interface=vpns*" not in plain and plain_active >= 1
        and "interface=br0\n" in vpn_text and "interface=vpns*\n" in vpn_text and vpn_active >= 1,
        vpn_text,
    )
    no_dns_state = dict(state, interfaces=[])
    off_text, off_active = ifaces.render_dnsmasq(no_dns_state)
    on_text, on_active = ifaces.render_dnsmasq(no_dns_state, include_vpn=True)
    check(
        "include_vpn starts dnsmasq even without LAN DNS/DHCP interfaces",
        "no DHCP/DNS interfaces enabled" in off_text and off_active == 0
        and "interface=vpns*" in on_text and "server=1.1.1.1" in on_text and on_active == 1,
        on_text,
    )

    cfg = {
        "wan_if": "wan0",
        "lan_if": "lan0",
        "gui_port": 8443,
        "ipsec_pool": "10.20.0.0/24",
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
            {"name": "wan0", "kind": "physical", "zone": "wan", "addresses": ["203.0.113.2/24"],
             "dhcp4": False, "dhcp_server": {"enabled": False}, "dns": {"enabled": False}},
            {"name": "lan0", "kind": "physical", "zone": "lan", "addresses": ["192.168.56.1/24"],
             "dhcp4": False, "dhcp_server": {"enabled": False}, "dns": {"enabled": True}},
        ],
        "management": {"interface": "lan0", "ip": "192.168.56.1"},
    }
    groups = [
        {
            "id": "cigtest",
            "network": "10.30.0.16/28",
            "ipv6_network": "",
            "filter_default": "deny",
            "filter_rules": [
                {"id": "dns", "action": "accept", "proto": "udp",
                 "dest": "192.168.88.1", "dport": "53", "desc": "DNS FW", "enabled": True},
                {"id": "drop", "action": "drop", "proto": "tcp",
                 "dest": "192.168.56.0/24", "dport": "", "desc": "no LAN", "enabled": True},
            ],
        }
    ]
    oc = {"enabled": True, "port": 443, "network": "10.30.0.0/24", "ipv6_network": ""}
    text = rules.render_firewall(cfg, [], [], state=fw_state, ocserv=oc, vpn_groups=groups)
    inp = text.split("chain input {", 1)[1].split("chain ips", 1)[0]
    fwd = text.split("chain forward {", 1)[1].split("chain output {", 1)[0]
    accept_line = ('iifname "vpns*" ip saddr 10.30.0.16/28 ip daddr 192.168.88.1/32 '
                   'udp dport 53 accept comment "vpn-group cigtest: DNS FW"')
    deny_line = 'iifname "vpns*" ip saddr 10.30.0.16/28 drop comment "vpn-group cigtest: default deny"'
    check(
        "group filter rules are rendered in both input and forward chains",
        accept_line in inp and accept_line in fwd
        and deny_line in inp and deny_line in fwd
        and 'ip daddr 192.168.56.0/24 tcp drop comment "vpn-group cigtest: no LAN"' not in inp
        and 'ip daddr 192.168.56.0/24 meta l4proto tcp drop comment "vpn-group cigtest: no LAN"' in fwd,
        inp,
    )
    check(
        "input group filters run after built-in management and before unmatched drop",
        inp.index('iifname "vpns*" tcp dport 22 accept')
        < inp.index(accept_line)
        < inp.index(deny_line)
        < inp.index('counter comment "unmatched input"'),
        inp,
    )
    check(
        "input group default deny still allows earlier management SSH rule",
        'iifname "vpns*" tcp dport 22 accept' in inp
        and inp.index('iifname "vpns*" tcp dport 22 accept') < inp.index(deny_line),
    )

    root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
    rules_py = (APP / "rules.py").read_text(encoding="utf-8")
    openconnect_html = (APP / "templates" / "openconnect.html").read_text(encoding="utf-8")
    check(
        "root helper wires include_vpn through apply/plan and ocserv-apply",
        "def _dnsmasq_include_vpn()" in root_py
        and "render_dnsmasq(\n            state, include_vpn=_dnsmasq_include_vpn()\n        )" in root_py
        and "render_dnsmasq(proposal, include_vpn=_dnsmasq_include_vpn())" in root_py
        and "render_dnsmasq(state, include_vpn=_dnsmasq_include_vpn())" in root_py
        and "dnsmasq_update: tuple[str, int] | None = None" in root_py
        and "include_vpn=bool(settings[\"enabled\"])" in root_py
        and "write_file(DNSMASQ_CONF, dns_text, 0o644)" in root_py
        and 'run(["systemctl", "restart", "dnsmasq"], timeout=60)' in root_py,
    )
    check(
        "firewall template renders group filters in input chain",
        "# OpenConnect group filters also apply to traffic to the firewall itself" in rules_py
        and "(input allow rules) ---" in rules_py
        and rules_py.index("OpenConnect group filters also apply") < rules_py.index("managed by WebGUI (input allow rules)"),
    )
    check(
        "OpenConnect group UI documents input-chain and VPN DNS behavior",
        "für Traffic an die Firewall selbst (Input-Chain)" in openconnect_html
        and "lauscht bei aktivem OpenConnect automatisch auch auf" in openconnect_html
        and "vpns*" in openconnect_html,
    )
    check(
        "new UI hint is translated and all template keys present",
        all(
            key in i18n_catalog.TEXT_EN
            for template in (APP / "templates").glob("*.html")
            for key in i18n.extract_template_keys(template.read_text(encoding="utf-8"))
        )
        and i18n_catalog.TEXT_EN.get(
            "Die Regeln gelten für weitergeleiteten VPN-Traffic"
        )
        == "The rules apply to forwarded VPN traffic",
    )
    check("product version is 0.8.16", config.PRODUCT_VERSION == "0.8.16", config.PRODUCT_VERSION)

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 49 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
