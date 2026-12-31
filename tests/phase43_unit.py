"""Phase 43 unit tests: Geo-IP filter, multiple WAN IPs, OpenConnect bind IP,
console installer topology/DHCP/DNS setup and built-in default firewall.
"""

from __future__ import annotations

import copy
import importlib.util
import ipaddress
import json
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

    def _dump(value, indent=0):
        prefix = " " * indent
        if isinstance(value, dict):
            lines = []
            for key, item in value.items():
                if isinstance(item, (dict, list)):
                    lines.append(f"{prefix}{key}:")
                    lines.append(_dump(item, indent + 2))
                else:
                    lines.append(f"{prefix}{key}: {_scalar(item)}")
            return "\n".join(lines)
        if isinstance(value, list):
            lines = []
            for item in value:
                if isinstance(item, (dict, list)):
                    lines.append(f"{prefix}-")
                    lines.append(_dump(item, indent + 2))
                else:
                    lines.append(f"{prefix}- {_scalar(item)}")
            return "\n".join(lines)
        return f"{prefix}{_scalar(value)}"

    def _scalar(value):
        if isinstance(value, bool):
            return "true" if value else "false"
        if value is None:
            return "null"
        return str(value)

    _yaml.safe_dump = lambda data, **kwargs: _dump(data) + "\n"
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
    geoip = load("geoip")
    rules = load("rules")
    ifaces = load("interfaces")
    inst = load("installer")
    oc = load("openconnect")

    # ------------------------------------------------------------- Geo-IP
    state = geoip.default_state()
    check(
        "geoip default state disabled and empty",
        state["enabled"] is False and state["countries"] == [] and state["feeds"] == {},
    )
    parsed4 = geoip.parse_country_feed(
        "# comment\n1.2.3.0/24\n1.2.4.0/24\n1.2.3.0/24\n10.0.0.0/8\n2001:db8::/32\nnot-an-ip\n",
        "ipv4",
    )
    check(
        "geoip parses/collapses IPv4 feed and ignores private/non-global",
        parsed4 == ["1.2.3.0/24", "1.2.4.0/24"],
        str(parsed4),
    )
    parsed6 = geoip.parse_country_feed("2001:4860::/32\n2001:4861::/32\n192.0.2.0/24\n", "ipv6")
    check("geoip parses/collapses IPv6 feed only", parsed6 == ["2001:4860::/31"], str(parsed6))
    state = geoip.normalize_state(
        {
            "enabled": True,
            "countries": ["DE", "fr", "de"],
            "feeds": {
                "de": {"ipv4": ["1.2.3.0/24"], "ipv6": ["2001:4860::/32"], "updated_at": 100},
                "fr": {"ipv4": ["5.6.7.0/24"], "updated_at": 200, "error": "x"},
            },
            "updated_at": 200,
        }
    )
    check(
        "geoip normalizes country codes and sorts",
        state["countries"] == ["de", "fr"] and state["enabled"] is True,
    )
    v4, v6 = geoip.effective_entries(state)
    check(
        "geoip effective entries merge selected countries",
        v4 == ["1.2.3.0/24", "5.6.7.0/24"] and v6 == ["2001:4860::/32"],
        f"{v4} {v6}",
    )
    disabled = dict(state)
    disabled["enabled"] = False
    check("geoip disabled yields no entries", geoip.effective_entries(disabled) == ([], []))
    summary = geoip.summary(state)
    check(
        "geoip summary counts countries/errors/entries",
        summary["countries"] == 2
        and summary["errors"] == 1
        and summary["entries_ipv4"] == 2
        and summary["entries_ipv6"] == 1
        and summary["last_update"] == 200,
        str(summary),
    )
    try:
        geoip.normalize_country("deu")
        bad_code = False
    except geoip.GeoIpError:
        bad_code = True
    check("geoip rejects invalid country code", bad_code)
    try:
        geoip.parse_country_feed("1.2.3.0/24", "ipv6")
        wrong_family = False
    except Exception:
        wrong_family = True
    check("geoip parses family-specific feeds", geoip.parse_country_feed("1.2.3.0/24", "ipv6") == [])
    check(
        "geoip feed URLs use ipdeny aggregated feeds",
        geoip.country_feed_url("de", "ipv4")
        == "https://www.ipdeny.com/ipblocks/data/aggregated/de-aggregated.zone"
        and geoip.country_feed_url("DE", "ipv6")
        == "https://www.ipdeny.com/ipv6/ipaddresses/aggregated/de-aggregated.zone",
    )
    check("geoip provides country choices", len(geoip.country_choices()) >= 10)

    # Geo-IP firewall rendering
    cfg = {"wan_if": "wan0", "lan_if": "lan0", "gui_port": 8443, "ipsec_pool": "10.20.0.0/24",
           "ipsec_configured": False, "wireguard": {"enabled": False}}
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
             "dhcp4": False, "dhcp_server": {"enabled": True, "start": "192.168.56.100",
             "end": "192.168.56.200", "lease": "12h"}, "dns": {"enabled": True}},
        ],
        "management": {"interface": "lan0", "ip": "192.168.56.1"},
    }
    geo_text = rules.render_firewall(
        cfg,
        [],
        [],
        state=fw_state,
        filter_rules=rules.default_filter_rules(["wan0"]),
        geoip=state,
    )
    check(
        "firewall includes geoip sets and incoming-only drop rules",
        "set geo_ipv4 {" in geo_text
        and "set geo_ipv6 {" in geo_text
        and "1.2.3.0/24" in geo_text
        and 'ct state new ip saddr @geo_ipv4 drop comment "geoip ipv4 src"' in geo_text
        and 'ct state new ip6 saddr @geo_ipv6 drop comment "geoip ipv6 src"' in geo_text
        and "ip daddr @geo_ipv4 drop" not in geo_text
        and "ip6 daddr @geo_ipv6 drop" not in geo_text,
    )
    geo_off = rules.render_firewall(
        cfg, [], [], state=fw_state, geoip=disabled
    )
    check("geoip disabled omits geo sets", "set geo_ipv4" not in geo_off)

    # ----------------------------------------------- built-in baseline rules
    check(
        "default firewall has bad_ipv6 set",
        "set bad_ipv6 {" in geo_text and "2001:db8::/32" in geo_text and "fe80::/10" not in geo_text.split("set bad_ipv6", 1)[1].split("}", 1)[0],
    )
    check(
        "default firewall has built-in baseline rules with own descriptions",
        "ct state { invalid } drop" in geo_text
        and "ct state { established, related } accept" in geo_text
        and "ct state { untracked } accept" not in geo_text
        and 'ip6 saddr @bad_ipv6 drop comment "Drop reserved or invalid IPv6 sources"' in geo_text
        and 'ip6 daddr @bad_ipv6 drop comment "Drop reserved or invalid IPv6 destinations"' in geo_text
        and 'ip6 hoplimit 1 meta l4proto ipv6-icmp drop comment "Drop ICMPv6 with hop limit 1"' in geo_text
        and 'udp dport 33434-33534 accept comment "Allow UDP traceroute probes"' in geo_text
        and 'ip6 saddr fe80::/10 udp dport 546 accept comment "Allow DHCPv6 client replies"' in geo_text
        and 'meta l4proto ipv6-icmp accept comment "Allow ICMPv6 forwarding"' in geo_text
        and 'meta l4proto 139 accept comment "Allow HIP protocol 139"' not in geo_text
        and 'iifname "wan0" ct state { invalid } drop comment "Drop invalid forward connection state"' in geo_text
        and 'iifname "wan0" ct state { established, related } accept comment "Allow established and related forward"' in geo_text
        and 'iifname "wan0" drop comment "Block WAN traffic unless explicitly allowed"' in geo_text,
    )
    wan_drop_index = geo_text.find('iifname "wan0" drop comment "Block WAN traffic unless explicitly allowed"')
    unmatched_index = geo_text.find('counter comment "unmatched forward"', wan_drop_index)
    check(
        "WAN-not-DSTNAT drop is at the end of forward before unmatched counter",
        wan_drop_index > 0 and unmatched_index > wan_drop_index,
    )

    # ------------------------------------------------- multiple addresses
    inv = [
        {"name": "ens18", "kind": "physical", "mac": "52:54:00:00:00:01", "state": "up"},
        {"name": "ens19", "kind": "physical", "mac": "52:54:00:00:00:02", "state": "up"},
    ]
    norm = ifaces.normalize_state(
        {
            "adopted": True,
            "interfaces": [
                {
                    "name": "ens18", "kind": "physical", "mac": "52:54:00:00:00:01",
                    "zone": "wan",
                    "addresses": ["203.0.113.2/24", "203.0.113.3/24", "203.0.113.2/24", "2001:db8::2/64"],
                },
                {
                    "name": "ens19", "kind": "physical", "mac": "52:54:00:00:00:02",
                    "zone": "lan", "addresses": ["192.168.56.1/24", "192.168.57.1/24"],
                },
            ],
        },
        inv,
    )
    wan = next(i for i in norm["interfaces"] if i["name"] == "ens18")
    check(
        "interface supports multiple IPv4/IPv6 addresses",
        wan["addresses"] == ["203.0.113.2/24", "203.0.113.3/24", "2001:db8::2/64"],
        str(wan["addresses"]),
    )
    entries = ifaces.wan_address_entries(norm)
    check(
        "WAN address entries expose selectable name: IP display",
        len(entries) == 3
        and entries[0]["display"] == "ens18: 203.0.113.2"
        and all(e["zone"] == "wan" for e in entries),
        str(entries),
    )
    check(
        "address entries include LAN addresses with labels",
        len(ifaces.address_entries(norm)) == 5,
    )
    norm_labeled = copy.deepcopy(norm)
    norm_labeled["interfaces"][0]["label"] = "Haupt-WAN"
    entries2 = ifaces.wan_address_entries(norm_labeled)
    check("WAN address display uses speaking label", entries2[0]["display"] == "Haupt-WAN: 203.0.113.2")
    # Gateway validation accepts any subnet of multi-address WAN
    norm_gw = ifaces.normalize_state(
        {
            "adopted": True,
            "interfaces": [
                {"name": "ens18", "kind": "physical", "mac": "52:54:00:00:00:01", "zone": "wan",
                 "addresses": ["203.0.113.2/24", "198.51.100.2/24"], "gateway": "198.51.100.1"},
                {"name": "ens19", "kind": "physical", "mac": "52:54:00:00:00:02", "zone": "lan",
                 "addresses": ["192.168.56.1/24"]},
            ],
        },
        inv,
    )
    check(
        "WAN gateway may belong to any configured WAN subnet",
        next(i for i in norm_gw["interfaces"] if i["name"] == "ens18")["gateway"] == "198.51.100.1",
    )

    # DHCP WAN with additional static IPv4/IPv6 addresses
    norm_dhcp = ifaces.normalize_state(
        {
            "adopted": True,
            "interfaces": [
                {"name": "ens18", "kind": "physical", "mac": "52:54:00:00:00:01", "zone": "wan",
                 "dhcp4": True, "addresses": ["203.0.113.3/24", "2001:db8::3/64"]},
                {"name": "ens19", "kind": "physical", "mac": "52:54:00:00:00:02", "zone": "lan",
                 "addresses": ["192.168.56.1/24"]},
            ],
        },
        inv,
    )
    wan_dhcp = next(i for i in norm_dhcp["interfaces"] if i["name"] == "ens18")
    check(
        "WAN DHCP may combine with additional static addresses",
        wan_dhcp["dhcp4"] is True and wan_dhcp["addresses"] == ["203.0.113.3/24", "2001:db8::3/64"],
        str(wan_dhcp),
    )
    check(
        "extra WAN addresses from DHCP interface are selectable",
        [e["ip"] for e in ifaces.wan_address_entries(norm_dhcp)] == ["203.0.113.3", "2001:db8::3"],
    )

    # -------------------------------------------------- dstnat ext_ip/rule
    nat_norm = rules.normalize_dstnat(
        {"id": "x", "proto": "tcp", "iif": "ens18", "ext_ip": "203.0.113.3",
         "ext_port": "443", "int_ip": "192.168.56.50", "int_port": "8443", "enabled": True},
        "ens18",
        [],
    )
    check("dstnat normalization keeps ext_ip", nat_norm["ext_ip"] == "203.0.113.3")
    srcnat_norm = rules.normalize_srcnat(
        {"id": "s", "action": "snat", "oif": "ens18", "to": "203.0.113.3", "enabled": True},
        [],
    )
    check("srcnat normalization accepts WAN address", srcnat_norm["to"] == "203.0.113.3")

    # ------------------------------------------------------ OpenConnect bind
    settings = oc.normalize_settings({"enabled": True, "port": 443, "network": "10.30.0.0/24",
                                      "bind_ip": "203.0.113.3"})
    check("openconnect settings keep bind_ip", settings["bind_ip"] == "203.0.113.3")
    conf = oc.render_config(settings, [])
    check("openconnect config renders listen-host", "listen-host = 203.0.113.3" in conf)
    defaults = oc.normalize_settings({"enabled": True, "port": 443, "network": "10.30.0.0/24"})
    check("openconnect bind_ip defaults to empty", defaults["bind_ip"] == "" and "listen-host =" not in oc.render_config(defaults, []))
    try:
        oc.normalize_settings({"enabled": True, "port": 443, "network": "10.30.0.0/24", "bind_ip": "bad"})
        oc_bad = False
    except oc.OpenConnectError:
        oc_bad = True
    check("openconnect rejects invalid bind_ip", oc_bad)

    oc_cfg = dict(cfg)
    oc_cfg["ipsec_configured"] = False
    fw_open = rules.render_firewall(
        oc_cfg, [], [], state=fw_state,
        ocserv={"enabled": True, "port": 443, "network": "10.30.0.0/24", "ipv6_network": ""},
    )
    check(
        "openconnect without bind_ip opens port on WAN",
        'iifname "wan0" tcp dport 443 accept comment "openconnect tls"' in fw_open,
        fw_open[:200],
    )
    fw_bind = rules.render_firewall(
        oc_cfg, [], [], state=fw_state,
        ocserv={"enabled": True, "port": 443, "network": "10.30.0.0/24", "ipv6_network": "",
                "bind_ip": "203.0.113.3"},
    )
    check(
        "openconnect bind_ip restricts firewall accept to destination IP",
        'iifname "wan0" ip daddr 203.0.113.3 tcp dport 443 accept comment "openconnect tls"' in fw_bind
        and 'iifname "wan0" udp dport 443 accept comment "openconnect dtls"' not in fw_bind,
    )
    # DNAT with ext_ip renders daddr match
    nat = rules.normalize_nat_state(
        {"srcnat": [], "dstnat": [nat_norm]}, "ens18", []
    )
    fw_dst = rules.render_firewall(
        cfg, [], [], state=fw_state, nat_rules=nat
    )
    check(
        "dstnat ext_ip is rendered as ip daddr match",
        'iifname "ens18" ip daddr 203.0.113.3 tcp dport 443 dnat to 192.168.56.50:8443' in fw_dst,
        "",
    )

    # ----------------------------------------------------------- installer
    form = dict(inst.BASE_FORM)
    form.update(
        {
            "hostname": "fw43",
            "fqdn": "fw43.lab",
            "wan_if": "ens18",
            "wan_dhcp4": False,
            "wan_address4": "203.0.113.2/24",
            "wan_gateway": "203.0.113.1",
            "lan_if": "ens19",
            "lan_ipv4": "192.168.56.1/24",
            "lan_ipv6": "fd00:56::1/64",
            "dhcp_enabled": True,
            "dhcp_start": "192.168.56.100",
            "dhcp_end": "192.168.56.200",
            "dhcp_lease": "12h",
            "dns_enabled": True,
            "dns_upstream": "1.1.1.1, 9.9.9.9",
        }
    )
    built = inst.build_state(form, None, inv, {"lan_ip": "192.168.56.1", "lan_net": "192.168.56.0/24"})
    lan_item = next(i for i in built["state"]["interfaces"] if i["name"] == "ens19")
    wan_item = next(i for i in built["state"]["interfaces"] if i["name"] == "ens18")
    check(
        "installer builds adopted interface state with DHCP/DNS",
        built["state"]["adopted"] is True
        and lan_item["dhcp_server"] == {"enabled": True, "start": "192.168.56.100",
                                        "end": "192.168.56.200", "lease": "12h",
                                        "dns_servers": [], "ntp_servers": [],
                                        "domain": "", "gateway": "", "mtu": 0}
        and lan_item["dns"]["enabled"] is True
        and built["state"]["dns"]["upstream"] == ["1.1.1.1", "9.9.9.9"]
        and wan_item["addresses"] == ["203.0.113.2/24"],
    )
    check(
        "installer summary includes DHCP/DNS fields",
        built["summary"]["dhcp_enabled"] is True
        and built["summary"]["dhcp_start"] == "192.168.56.100"
        and built["summary"]["dns_enabled"] is True
        and built["summary"]["dns_upstream"] == "1.1.1.1, 9.9.9.9",
    )
    netplan = ifaces.render_netplan(built["state"])
    dns_text, dns_active = ifaces.render_dnsmasq(built["state"])
    check(
        "installer state renders netplan and dnsmasq for DHCP/DNS",
        "ens18:" in netplan and "203.0.113.2/24" in netplan
        and "dhcp-range=set:if_ens19,192.168.56.100,192.168.56.200,255.255.255.0,12h" in dns_text
        and "server=1.1.1.1" in dns_text and dns_active >= 1,
        f"netplan={netplan!r} dns={dns_text!r} active={dns_active}",
    )
    form_dhcp = dict(form)
    form_dhcp["dhcp_enabled"] = False
    form_dhcp["dns_enabled"] = False
    built2 = inst.build_state(form_dhcp, None, inv, {})
    lan2 = next(i for i in built2["state"]["interfaces"] if i["name"] == "ens19")
    dns_text2, dns_active2 = ifaces.render_dnsmasq(built2["state"])
    check(
        "installer can disable DHCP and DNS on LAN",
        lan2["dhcp_server"]["enabled"] is False and lan2["dns"]["enabled"] is False
        and dns_active2 == 0 and "no DHCP/DNS interfaces enabled" in dns_text2,
    )
    form_bridge = dict(form)
    form_bridge.update(
        {
            "dedicated_mgmt": True,
            "mgmt_if": "ens20",
            "mgmt_ipv4": "192.168.99.1/24",
            "create_bridge": True,
            "bridge_name": "br0",
            "bridge_auto": False,
            "bridge_members": ["ens19"],
            "lan_if": "br0",
            "lan_ipv4": "192.168.56.1/24",
        }
    )
    inv3 = inv + [{"name": "ens20", "kind": "physical", "mac": "52:54:00:00:00:03", "state": "up"}]
    built3 = inst.build_state(form_bridge, None, inv3, {})
    names3 = {i["name"]: i for i in built3["state"]["interfaces"]}
    check(
        "installer supports dedicated management and LAN bridge",
        names3["br0"]["kind"] == "bridge"
        and names3["br0"]["members"] == ["ens19"]
        and names3["ens20"]["zone"] == "mgmt"
        and names3["ens20"]["addresses"] == ["192.168.99.1/24"]
        and built3["summary"]["mgmt_interface"] == "ens20"
        and built3["summary"]["lan_interface"] == "br0",
    )

    # ------------------------------------------------------ GUI wizard gone
    main_py = (APP / "main.py").read_text(encoding="utf-8")
    base_html = (APP / "templates" / "base.html").read_text(encoding="utf-8")
    check(
        "GUI installer wizard routes/template removed",
        not (APP / "templates" / "installer.html").exists()
        and "/installer/preview" not in main_py
        and "/installer/apply" not in main_py
        and 'href="/installer"' not in base_html
        and '@app.get("/installer")' in main_py,
    )
    wizard_text = (REPO / "provision" / "console_wizard.sh").read_text(encoding="utf-8")
    install_text = (REPO / "provision" / "install.sh").read_text(encoding="utf-8")
    check(
        "console installer asks full topology, DHCP and DNS",
        all(
            token in wizard_text
            for token in (
                "DEDICATED_MGMT",
                "CREATE_BRIDGE",
                "BRIDGE_MEMBERS",
                "MGMT_IPV4",
                "MGMT_IPV6",
                "LAN_IPV6",
                "WAN_ADDRESS4",
                "WAN_GATEWAY",
                "DHCP_ENABLED",
                "DHCP_START",
                "DHCP_END",
                "DHCP_LEASE",
                "DNS_ENABLED",
                "DNS_UPSTREAM",
            )
        )
        and "install_form_json" in install_text
        and "interfaces-apply-initial" in install_text,
    )
    mig = (APP / "migrations.py").read_text(encoding="utf-8")
    check("schema 29 migrations keep geoip/default rules and refresh descriptions", "CURRENT_SCHEMA = 29" in mig and "_migrate_v24" in mig and "_migrate_v25" in mig and "_migrate_v26" in mig and "_migrate_v27" in mig and "_migrate_v28" in mig and "_migrate_v29" in mig)
    backup = (APP / "configbackup.py").read_text(encoding="utf-8")
    check(
        "config backup includes geoip state and systemd units",
        '"geoip.json"' in backup and "scutarius-geoip.service" in backup and "scutarius-geoip.timer" in backup,
    )
    check(
        "version bumped to 0.8.59",
        'PRODUCT_VERSION = "0.8.3"' not in (APP / "config.py").read_text(encoding="utf-8")
        and 'PRODUCT_VERSION = "0.8.59"' in (APP / "config.py").read_text(encoding="utf-8"),
    )

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 43 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
