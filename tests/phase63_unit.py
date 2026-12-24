"""Phase 63 unit tests: Firewall IPv4/IPv6 menu split and live kernel routes."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {str(detail)[:1200]}")
        FAILURES.append(name)


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, APP / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def main() -> int:
    config = load("config")
    rules = load("rules")
    kr = load("kernelroutes")
    i18n = load("i18n")
    i18n_catalog = load("i18n_catalog")

    lists = [
        {"name": "lan4", "family": "ipv4", "entries": ["192.168.1.0/24"]},
        {"name": "lan6", "family": "ipv6", "entries": ["fd00:1::/64"]},
    ]
    list_index = rules.address_lists_index(lists)
    family_cases = [
        ({"proto": "tcp", "dport": "443"}, ("ipv4", "ipv6")),
        ({"proto": "tcp", "dport": "443", "family": "ipv6"}, ("ipv6",)),
        ({"proto": "any", "source": "192.168.1.0/24", "family": "ipv4"}, ("ipv4",)),
        ({"proto": "any", "source": "192.168.1.0/24"}, ("ipv4",)),
        ({"proto": "tcp", "dest": "fd00::/8"}, ("ipv6",)),
        ({"proto": "icmp"}, ("ipv4",)),
        ({"proto": "icmpv6"}, ("ipv6",)),
        ({"proto": "any", "hoplimit": 1}, ("ipv6",)),
        ({"proto": "any", "source_list": "lan4"}, ("ipv4",)),
        ({"proto": "tcp", "dest_list": "lan6"}, ("ipv6",)),
        ({"proto": "any", "source": "@bad_ipv6"}, ("ipv6",)),
    ]
    check(
        "legacy filter family inference covers addresses, lists, ICMP and hoplimit",
        all(
            rules.filter_rule_families(rule, list_index) == expected
            for rule, expected in family_cases
        ),
        str([(rule, rules.filter_rule_families(rule, list_index)) for rule, _ in family_cases]),
    )
    check(
        "normalized filter rules always carry exactly one family",
        rules.normalize_filter_rule({"chain": "input", "proto": "tcp", "dport": "443"}, [])["family"] == "ipv4"
        and rules.normalize_filter_rule({"chain": "input", "proto": "tcp", "dport": "443", "family": "ipv6"}, [])["family"] == "ipv6"
        and rules.filter_rule_matches_family({"proto": "any", "source": "10.0.0.0/8"}, "ipv4", list_index)
        and not rules.filter_rule_matches_family({"proto": "any", "source": "10.0.0.0/8"}, "ipv6", list_index)
        and rules.filter_rule_matches_family({"proto": "tcp", "dport": "22", "family": "ipv6"}, "ipv6", list_index)
        and not rules.filter_rule_matches_family({"proto": "tcp", "dport": "22", "family": "ipv6"}, "ipv4", list_index)
        and rules.filter_rule_matches_family({"proto": "icmpv6", "family": "ipv6"}, "ipv6", list_index)
        and not rules.filter_rule_matches_family({"proto": "icmp", "family": "ipv4"}, "ipv6", list_index),
    )

    items = [
        {"id": "a4", "n": 1},
        {"id": "b6", "n": 2},
        {"id": "c4", "n": 3},
        {"id": "d6", "n": 4},
        {"id": "e4", "n": 5},
    ]
    reordered = rules.reorder_selected_items(items, ["e4", "a4", "c4"])
    check(
        "filtered reorder keeps other-family rules in their slots",
        [entry["id"] for entry in reordered] == ["e4", "b6", "a4", "d6", "c4"],
        str(reordered),
    )
    check(
        "filtered reorder rejects unknown, duplicate or empty id lists",
        rules.reorder_selected_items(items, ["a4", "a4"]) is None
        and rules.reorder_selected_items(items, ["missing"]) is None
        and rules.reorder_selected_items(items, []) is None,
    )

    base = (APP / "templates" / "base.html").read_text(encoding="utf-8")
    css = (APP / "static" / "style.css").read_text(encoding="utf-8")
    check(
        "Sidebar has one flat Firewall entry and firewall page has family segmented control",
        'href="/firewall"' in base
        and "Firewall</a>" in base
        and "nav-group" not in base
        and "nav-subnav" not in base
        and "Adressfamilie" in (APP / "templates" / "firewall.html").read_text(encoding="utf-8")
        and "ds-segmented" in (APP / "templates" / "firewall.html").read_text(encoding="utf-8")
        and "firewall?family=ipv4&amp;tab={{ active_tab }}" in (APP / "templates" / "firewall.html").read_text(encoding="utf-8")
        and "firewall?family=ipv6&amp;tab={{ active_tab }}" in (APP / "templates" / "firewall.html").read_text(encoding="utf-8"),
    )

    firewall_html = (APP / "templates" / "firewall.html").read_text(encoding="utf-8")
    main_py = (APP / "main.py").read_text(encoding="utf-8")
    root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
    routing_html = (APP / "templates" / "routing.html").read_text(encoding="utf-8")
    check(
        "Firewall template passes family in all forms and splits views",
        firewall_html.count('<form') == firewall_html.count('name="family"')
        and 'value="{{ family }}"' in firewall_html
        and 'Nur IPv4-Filterregeln' in firewall_html
        and "NAT (IPv6)" in firewall_html
        and "kein NAT66" in firewall_html
        and "Adresslisten <span" in firewall_html
        and "<th>Aktion</th><th>Proto</th><th>Quelle</th>" not in firewall_html
        and 'class="ds-th-sort" data-ds-sort="proto"' in firewall_html
        and 'class="ds-th-sort" data-ds-sort="source"' in firewall_html
        and "{% if family == 'ipv4' %}<option value=\"icmp\"" in firewall_html
        and "{% if family == 'ipv6' %}<option value=\"icmpv6\"" in firewall_html
        and 'id="filter-add-hoplimit"' in firewall_html
        and 'id="filter-edit-hoplimit"' in firewall_html
        and "IPv6-Hop-Limit (optional, 0–255)" in firewall_html
        and 'name="family"' in firewall_html
        and 'data-fw-panel="nat"' in firewall_html,
        f"forms={firewall_html.count('<form')} "
        f"family_inputs={firewall_html.count('name=' + chr(34) + 'family' + chr(34))}",
    )
    check(
        "Firewall backend builds family-specific views and preserves family redirects",
        "FIREWALL_FAMILIES = (\"ipv4\", \"ipv6\")" in main_py
        and "def _firewall_family(" in main_py
        and "def _firewall_url(" in main_py
        and "fwrules.filter_rule_families(entry, lists_index)" in main_py
        and "nat = {\"srcnat\": [], \"dstnat\": []}" in main_py
        and "family=family" in main_py
        and '"fw_family": _firewall_family(' in main_py
        and '"fw_tab":' in main_py
        and "IPv6-NAT wird nicht unterstuetzt" in main_py
        and "fwrules.reorder_selected_items(" in main_py,
    )
    check(
        "All templates including new navigation/routing texts have English translations",
        all(
            key in i18n_catalog.TEXT_EN
            for page in (APP / "templates").glob("*.html")
            for key in i18n.extract_template_keys(page.read_text(encoding="utf-8"))
        )
        and i18n_catalog.TEXT_EN.get("Aktuelle Kernel-Routen (main-Tabelle, nur lesen)")
        == "Current kernel routes (main table, read-only)"
        and i18n_catalog.TEXT_EN.get("schreibgeschützt") == "read-only",
    )

    # ------------------------------------------------- Kernel live route parser
    sample_v4 = json.dumps([
        {"dst": "default", "gateway": "10.0.2.2", "dev": "wan0", "protocol": "dhcp",
         "prefsrc": "10.0.2.15", "metric": 100, "flags": []},
        {"dst": "192.168.56.0/24", "dev": "lan0", "protocol": "kernel", "scope": "link",
         "prefsrc": "192.168.56.10", "metric": 100, "flags": []},
        {"dst": "192.168.254.1", "gateway": "10.0.2.2", "dev": "wan0", "protocol": "dhcp",
         "prefsrc": "10.0.2.15", "metric": 100, "flags": []},
        {"dst": "198.51.100.0/24", "gateway": "192.168.56.1", "dev": "lan0",
         "protocol": "static", "metric": 100, "flags": ["onlink"]},
        {"dst": "203.0.113.0/24", "metric": 50, "protocol": "bgp",
         "nexthops": [
             {"gateway": "192.168.56.2", "dev": "lan0", "weight": 1, "flags": []},
             {"gateway": "192.168.56.3", "dev": "lan0", "weight": 2, "flags": []},
         ]},
    ])
    live_v4 = kr.parse_live_routes(sample_v4, "ipv4")
    check(
        "Live IPv4 parser includes DHCP/connected/static/dynamic and multipath rows",
        len(live_v4) == 6
        and live_v4[0]["destination"] == "0.0.0.0/0"
        and live_v4[0]["protocol"] == "dhcp"
        and live_v4[0]["gateway"] == "10.0.2.2"
        and live_v4[0]["metric"] == 100
        and any(r["destination"] == "192.168.56.0/24" and r["protocol"] == "kernel" for r in live_v4)
        and any(r["destination"] == "198.51.100.0/24" and r["onlink"] is True for r in live_v4)
        and sum(1 for r in live_v4 if r["destination"] == "203.0.113.0/24") == 2
        and [r["gateway"] for r in live_v4 if r["destination"] == "203.0.113.0/24"]
        == ["192.168.56.2", "192.168.56.3"]
        and all(
            r["nexthop_count"] == 2 for r in live_v4 if r["destination"] == "203.0.113.0/24"
        ),
        str(live_v4),
    )
    sample_v6 = json.dumps([
        {"dst": "fd00:88::/64", "dev": "br0", "protocol": "kernel", "metric": 256, "flags": [], "pref": "medium"},
        {"dst": "default", "gateway": "fe80::1", "dev": "wan0", "protocol": "ra", "metric": 1024, "flags": [], "expires": 1800},
    ])
    live_v6 = kr.parse_live_routes(sample_v6, "ipv6")
    check(
        "Live IPv6 parser handles default/RA/connected routes",
        len(live_v6) == 2
        and live_v6[0]["destination"] == "::/0"
        and live_v6[0]["protocol"] == "ra"
        and live_v6[0]["expires"] == 1800
        and live_v6[1]["destination"] == "fd00:88::/64"
        and all(r["family"] == "ipv6" for r in live_v6),
        str(live_v6),
    )
    check(
        "Live parser accepts empty output",
        kr.parse_live_routes("", "ipv4") == []
        and kr.parse_live_routes("[]", "ipv6") == [],
    )
    for label, payload, family in (
        ("invalid JSON", "not-json", "ipv4"),
        ("invalid family", "[]", "ipv5"),
        ("non-list JSON", "{}", "ipv4"),
    ):
        failed = False
        try:
            kr.parse_live_routes(payload, family)
        except kr.KernelRoutesError:
            failed = True
        check(f"Live parser rejects {label}", failed)

    spec_managed = kr.route_spec(kr.normalize_route(
        {"id": "111111111111", "destination": "198.51.100.0/24", "gateway": "192.168.56.1",
         "device": "lan0", "metric": 100, "onlink": True, "enabled": True},
        ["lan0", "wan0"],
    ))
    spec_v6 = kr.route_spec(kr.normalize_route(
        {"id": "222222222222", "destination": "default", "family": "ipv6",
         "gateway": "fe80::1", "device": "wan0", "metric": 1024, "enabled": True},
        ["lan0", "wan0"],
    ))
    managed_v4 = next(r for r in live_v4 if r["destination"] == "198.51.100.0/24")
    dynamic_v4 = live_v4[0]
    managed_v6 = live_v6[0]
    check(
        "Live route managed matching distinguishes managed and dynamic routes",
        kr.live_route_is_managed(managed_v4, [spec_managed]) is True
        and kr.live_route_is_managed(dynamic_v4, [spec_managed]) is False
        and kr.live_route_is_managed(managed_v6, [spec_v6]) is True
        and kr.live_route_is_managed({**managed_v4, "onlink": False}, [spec_managed]) is False,
        str((managed_v4, spec_managed)),
    )

    check(
        "Kernel routes status exposes read-only live current routes",
        "def _kernel_routes_live(" in root_py
        and '["ip", "-j", flag, "route", "show", "table", "main"]' in root_py
        and "kernmod.parse_live_routes(proc.stdout, family)" in root_py
        and 'route["managed"] = kernmod.live_route_is_managed(route, specs)' in root_py
        and '"current": _kernel_routes_live(state, runtime)' in root_py
        and "def parse_live_routes(" in (APP / "kernelroutes.py").read_text(encoding="utf-8")
        and "def live_route_is_managed(" in (APP / "kernelroutes.py").read_text(encoding="utf-8"),
    )
    current_block = routing_html.split('id="current-kernel-routes"', 1)[1]
    current_block = current_block.split("</section>", 1)[0]
    check(
        "Routing kernel tab renders current routes as read-only table with dynamic badges",
        "Aktuelle Kernel-Routen (main-Tabelle, nur lesen)" in routing_html
        and "kernel_status.current" in routing_html
        and "verwaltet" in current_block
        and "dynamisch" in current_block
        and "Keine aktuellen Kernel-Routen in der main-Tabelle." in current_block
        and "<form" not in current_block
        and "edit_" not in current_block
        and "action=" not in current_block,
        current_block[:800],
    )
    check("product version is 0.8.27", config.PRODUCT_VERSION == "0.8.27", config.PRODUCT_VERSION)

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 63 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
