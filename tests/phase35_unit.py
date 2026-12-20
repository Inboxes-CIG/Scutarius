"""Phase 35 unit tests: BGP prefix-list filters and OSPF/OSPFv3 area filters."""

from __future__ import annotations

import copy
import sys
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))
import routing  # noqa: E402

IFACES = ["wan0", "lan0", "br0", "lo"]
FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def expect_error(name: str, fn) -> None:
    try:
        fn()
    except routing.RoutingError as exc:
        check(name, True, str(exc))
    except Exception as exc:  # noqa: BLE001
        check(name, False, f"{type(exc).__name__}: {exc}")
    else:
        check(name, False, "kein RoutingError")


RAW = {
    "prefix_lists": [
        {
            "name": "pl_only_public_v4",
            "family": "ipv4",
            "desc": "allow public /21 only",
            "entries": [
                {"seq": 10, "action": "permit", "prefix": "203.0.113.0/24"},
                {"seq": 20, "action": "deny", "prefix": "0.0.0.0/0", "le": 32},
            ],
        },
        {
            "name": "pl_no_private_v4",
            "family": "ipv4",
            "desc": "deny RFC1918 from area 0",
            "entries": [
                {"seq": 10, "action": "deny", "prefix": "10.0.0.0/8", "le": 32},
                {"seq": 20, "action": "deny", "prefix": "172.16.0.0/12", "le": 32},
                {"seq": 30, "action": "deny", "prefix": "192.168.0.0/16", "le": 32},
                {"seq": 40, "action": "permit", "prefix": "0.0.0.0/0", "le": 32},
            ],
        },
        {
            "name": "pl_ula_v6",
            "family": "ipv6",
            "entries": [
                {"seq": 10, "action": "deny", "prefix": "fc00::/7", "le": 128},
                {"seq": 20, "action": "permit", "prefix": "2000::/3", "le": 128},
            ],
        },
    ],
    "route_maps": [
        {
            "name": "rm_set_lp",
            "entries": [
                {
                    "seq": 10,
                    "action": "permit",
                    "match_prefix_list": "pl_only_public_v4",
                    "set_local_pref": 150,
                }
            ],
        }
    ],
    "bgp": {
        "enabled": True,
        "asn": 65001,
        "router_id": "192.168.56.10",
        "neighbors": [
            {
                "id": "n1",
                "address": "192.168.56.11",
                "remote_as": 65002,
                "description": "v4 peer",
                "prefix_list_in": "pl_no_private_v4",
                "prefix_list_out": "pl_only_public_v4",
                "route_map_out": "rm_set_lp",
                "enabled": True,
            },
            {
                "id": "n2",
                "address": "fd00:56::11",
                "remote_as": 65002,
                "description": "v6 peer",
                "prefix_list_out": "pl_ula_v6",
                "enabled": True,
            },
            {
                "id": "n3",
                "address": "192.168.56.12",
                "remote_as": 65003,
                "enabled": True,
            },
        ],
        "networks": [{"id": "bn1", "prefix": "203.0.113.0/24", "enabled": True}],
        "redistribute": [],
    },
    "ospf": {
        "enabled": True,
        "router_id": "192.168.56.10",
        "networks": [
            {"id": "o1", "prefix": "192.168.56.0/24", "area": "0.0.0.0"},
            {"id": "o2", "prefix": "192.168.88.0/24", "area": "0.0.0.1"},
        ],
        "passive_interfaces": ["br0"],
        "redistribute": [
            {"id": "or1", "source": "connected", "route_map": "rm_set_lp", "enabled": True}
        ],
        "area_filters": [
            {
                "id": "af1",
                "area": "0.0.0.0",
                "direction": "out",
                "prefix_list": "pl_no_private_v4",
                "desc": "hide private area 0 networks",
                "enabled": True,
            },
            {
                "id": "af2",
                "area": "0.0.0.1",
                "direction": "in",
                "prefix_list": "pl_only_public_v4",
                "desc": "restrict summaries into area 1",
                "enabled": True,
            },
            {
                "id": "af3",
                "area": "0.0.0.2",
                "direction": "out",
                "prefix_list": "pl_only_public_v4",
                "enabled": False,
            },
        ],
    },
    "ospf6": {
        "enabled": True,
        "router_id": "192.168.56.10",
        "interfaces": [
            {"id": "i1", "name": "br0", "area": "0.0.0.0", "cost": 10, "enabled": True}
        ],
        "redistribute": [],
        "area_filters": [
            {
                "id": "af61",
                "area": "0.0.0.0",
                "direction": "out",
                "prefix_list": "pl_ula_v6",
                "desc": "hide ULA from other areas",
                "enabled": True,
            },
            {
                "id": "af62",
                "area": "0.0.0.1",
                "direction": "in",
                "prefix_list": "pl_ula_v6",
                "enabled": False,
            },
        ],
    },
}

state = routing.normalize_routing(copy.deepcopy(RAW), IFACES)
check(
    "default routing includes empty area_filters for OSPF and OSPFv3",
    routing.default_routing()["ospf"]["area_filters"] == []
    and routing.default_routing()["ospf6"]["area_filters"] == [],
)
check(
    "BGP neighbors store prefix-list in/out fields",
    state["bgp"]["neighbors"][0]["prefix_list_in"] == "pl_no_private_v4"
    and state["bgp"]["neighbors"][0]["prefix_list_out"] == "pl_only_public_v4"
    and state["bgp"]["neighbors"][1]["prefix_list_out"] == "pl_ula_v6"
    and state["bgp"]["neighbors"][2]["prefix_list_in"] == ""
    and state["bgp"]["neighbors"][2]["prefix_list_out"] == "",
    str(state["bgp"]["neighbors"]),
)
check(
    "legacy BGP state without prefix-list fields normalizes to empty",
    state["bgp"]["neighbors"][2].get("prefix_list_in") == ""
    and state["bgp"]["neighbors"][2].get("prefix_list_out") == "",
)
check(
    "OSPF/OSPFv3 area filters normalize and sort disabled entries",
    len(state["ospf"]["area_filters"]) == 3
    and state["ospf"]["area_filters"][0]["direction"] == "out"
    and state["ospf"]["area_filters"][1]["direction"] == "in"
    and state["ospf"]["area_filters"][2]["enabled"] is False
    and len(state["ospf6"]["area_filters"]) == 2
    and state["ospf6"]["area_filters"][1]["enabled"] is False,
    str(state["ospf"]["area_filters"]),
)

text = routing.render_frr(state)
for expected in (
    "neighbor 192.168.56.11 prefix-list pl_no_private_v4 in",
    "neighbor 192.168.56.11 prefix-list pl_only_public_v4 out",
    "neighbor 192.168.56.11 route-map rm_set_lp out",
    "neighbor fd00:56::11 prefix-list pl_ula_v6 out",
    "neighbor 192.168.56.12 activate",
    "area 0.0.0.0 filter-list prefix pl_no_private_v4 out",
    "area 0.0.0.1 filter-list prefix pl_only_public_v4 in",
    "area 0.0.0.0 filter-list prefix pl_ula_v6 out",
):
    check(f"FRR render contains: {expected}", expected in text, text)
check(
    "disabled OSPF area filters are omitted",
    "area 0.0.0.2 filter-list" not in text
    and "area 0.0.0.1 filter-list prefix pl_ula_v6" not in text,
)
check(
    "legacy neighbor without prefix lists gets no prefix-list line",
    "neighbor 192.168.56.12 prefix-list" not in text,
)
# Ensure BGP neighbor commands are rendered in the correct address-family block.
v4_block = text.split(" address-family ipv4 unicast", 1)[1].split(" exit-address-family", 1)[0]
v6_block = text.split(" address-family ipv6 unicast", 1)[1].split(" exit-address-family", 1)[0]
check(
    "BGP prefix-list filters are placed inside the neighbor address-family",
    "neighbor 192.168.56.11 prefix-list pl_only_public_v4 out" in v4_block
    and "neighbor fd00:56::11 prefix-list pl_ula_v6 out" in v6_block,
)


def mutate_and_expect(name: str, fn) -> None:
    data = copy.deepcopy(RAW)
    fn(data)
    expect_error(name, lambda data=data: routing.normalize_routing(data, IFACES))


mutate_and_expect(
    "BGP neighbor rejects missing prefix-list",
    lambda d: d["bgp"]["neighbors"][0].update({"prefix_list_out": "does_not_exist"}),
)
mutate_and_expect(
    "BGP IPv4 neighbor rejects IPv6 prefix-list",
    lambda d: d["bgp"]["neighbors"][0].update({"prefix_list_in": "pl_ula_v6"}),
)
mutate_and_expect(
    "BGP IPv6 neighbor rejects IPv4 prefix-list",
    lambda d: d["bgp"]["neighbors"][1].update({"prefix_list_out": "pl_only_public_v4"}),
)
mutate_and_expect(
    "prefix-list deletion in use by BGP neighbor is rejected",
    lambda d: d["prefix_lists"].remove(
        next(pl for pl in d["prefix_lists"] if pl["name"] == "pl_only_public_v4")
    ),
)
mutate_and_expect(
    "OSPF area filter rejects missing prefix-list",
    lambda d: d["ospf"]["area_filters"][0].update({"prefix_list": "missing"}),
)
mutate_and_expect(
    "OSPF area filter rejects IPv6 prefix-list",
    lambda d: d["ospf"]["area_filters"][0].update({"prefix_list": "pl_ula_v6"}),
)
mutate_and_expect(
    "OSPFv3 area filter rejects IPv4 prefix-list",
    lambda d: d["ospf6"]["area_filters"][0].update({"prefix_list": "pl_only_public_v4"}),
)
mutate_and_expect(
    "duplicate OSPF area filter for same area and direction rejected",
    lambda d: d["ospf"]["area_filters"].append(
        {"id": "af9", "area": "0.0.0.0", "direction": "out", "prefix_list": "pl_only_public_v4"}
    ),
)
mutate_and_expect(
    "invalid OSPF area filter direction rejected",
    lambda d: d["ospf"]["area_filters"][0].update({"direction": "sideways"}),
)
mutate_and_expect(
    "prefix-list deletion in use by OSPF area filter is rejected",
    lambda d: d["prefix_lists"].remove(
        next(pl for pl in d["prefix_lists"] if pl["name"] == "pl_no_private_v4")
    ),
)

# ------------------------------------------------------------------ web/UI
main_text = (repo / "webgui" / "app" / "main.py").read_text(encoding="utf-8")
template = (repo / "webgui" / "app" / "templates" / "routing.html").read_text(encoding="utf-8")
check(
    "main.py stores BGP prefix-list in/out on add and update",
    main_text.count('"prefix_list_in": str(form.get("prefix_list_in", ""))') == 2
    and main_text.count('"prefix_list_out": str(form.get("prefix_list_out", ""))') == 2
    and "/routing/ospf/area-filter/add" in main_text
    and "/routing/ospf/area-filter/delete" in main_text
    and "/routing/ospf6/area-filter/add" in main_text
    and "/routing/ospf6/area-filter/delete" in main_text,
)
check(
    "routing template exposes BGP prefix-list selectors and OSPF area filters",
    'name="prefix_list_in"' in template
    and 'name="prefix_list_out"' in template
    and template.count('name="prefix_list_in"') == 2
    and template.count('name="prefix_list_out"') == 2
    and 'action="/routing/ospf/area-filter/add"' in template
    and 'action="/routing/ospf6/area-filter/add"' in template
    and "OSPFv2 Area-Filter" in template
    and "OSPFv3 Area-Filter" in template
    and "out &ndash; aus dieser Area in andere Areas" in template
    and "keine privaten Netze aus Area 0" in template
    and "Prefix-Listen anwenden" in template,
)
check(
    "template displays prefix-list filter badges in BGP neighbor table",
    "PL in {{ n.prefix_list_in }}" in template
    and "PL out {{ n.prefix_list_out }}" in template
    and "RM in {{ n.route_map_in }}" in template
    and "RM out {{ n.route_map_out }}" in template,
)
readme_de = (repo / "README.md").read_text(encoding="utf-8")
readme_en = (repo / "README.en.md").read_text(encoding="utf-8")
ops = (repo / "docs" / "OPERATIONS.md").read_text(encoding="utf-8")
arch = (repo / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")
caps = (repo / "docs" / "CAPABILITIES.md").read_text(encoding="utf-8")
wiki_de = (repo / "wiki" / "Routing-DE.md").read_text(encoding="utf-8")
wiki_en = (repo / "wiki" / "Routing-EN.md").read_text(encoding="utf-8")
check(
    "docs and wiki document how to apply prefix lists to BGP and OSPF",
    "Prefix-Listen direkt eingehend/ausgehend" in readme_de
    and "prefix lists applied directly inbound/outbound" in readme_en
    and "Prefix-Listen anwenden (BGP und OSPF)" in ops
    and "area 0.0.0.0 filter-list prefix pl_area0_out out" in ops
    and "## BGP-/OSPF-Prefixlisten-Filter (Phase 35)" in arch
    and "## Phase 35 - Prefix-Listen fuer BGP und OSPF" in caps
    and "OSPFv2 Area-Filter" in wiki_de
    and "pl_area0_out" in wiki_de
    and "OSPFv2 Area Filter" in wiki_en
    and "pl_area0_out" in wiki_en,
)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 35 unit tests passed.")
