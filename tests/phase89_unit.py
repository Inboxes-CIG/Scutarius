"""Phase 89 unit tests: route-map BGP filters (inline prefix/ge/le), family checks and next-hop-self."""

from __future__ import annotations

import copy
import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import i18n  # noqa: E402
import i18n_catalog  # noqa: E402
import routing  # noqa: E402

IFACES = ["wan0", "lan0"]
FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {str(detail)[:1800]}")
        FAILURES.append(name)


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, APP / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def expect_error(name: str, fn) -> None:
    try:
        fn()
    except routing.RoutingError:
        check(name, True)
    except Exception as exc:  # noqa: BLE001
        check(name, False, f"{type(exc).__name__}: {exc}")
    else:
        check(name, False, "kein RoutingError")


RAW = {
    "prefix_lists": [
        {
            "name": "pl_in24",
            "family": "ipv4",
            "entries": [
                {"seq": 10, "action": "permit", "prefix": "0.0.0.0/0", "le": 24},
                {"seq": 20, "action": "permit", "prefix": "212.82.32.0/21"},
            ],
        },
        {
            "name": "pl_v6",
            "family": "ipv6",
            "entries": [{"seq": 10, "action": "permit", "prefix": "2a04:6c0::/29"}],
        },
        {
            "name": "pl_v4_other",
            "family": "ipv4",
            "entries": [{"seq": 10, "action": "permit", "prefix": "192.0.2.0/24"}],
        },
    ],
    "community_lists": [
        {"name": "blackhole-vse", "type": "standard", "entries": ["9063:9999"]},
        {"name": "cl_any", "type": "standard", "entries": ["65001:100"]},
    ],
    "route_maps": [
        {
            "name": "bgp_in",
            "desc": "accept max /24",
            "entries": [
                {
                    "seq": 10,
                    "action": "permit",
                    "match_prefix": "0.0.0.0/0",
                    "match_le": 24,
                }
            ],
        },
        {
            "name": "bgp_out",
            "desc": "prefixes or blackhole community",
            "entries": [
                {"seq": 10, "action": "permit", "match_prefix": "212.82.32.0/21"},
                {"seq": 20, "action": "permit", "match_prefix": "194.180.14.0/24"},
                {"seq": 30, "action": "permit", "match_community_list": "blackhole-vse"},
            ],
        },
        {
            "name": "bgp6_out",
            "entries": [
                {"seq": 10, "action": "permit", "match_prefix": "2a04:6c0::/29"}
            ],
        },
        {
            "name": "rm_community_any",
            "entries": [
                {"seq": 10, "action": "permit", "match_community_list": "cl_any"}
            ],
        },
        {
            "name": "rm_inline_list",
            "entries": [
                {
                    "seq": 10,
                    "action": "permit",
                    "match_prefix": "10.0.0.0/8",
                    "match_ge": 16,
                    "match_le": 24,
                    "match_community_list": "blackhole-vse",
                }
            ],
        },
    ],
    "bgp": {
        "enabled": True,
        "asn": 9067,
        "router_id": "212.82.33.173",
        "neighbors": [
            {
                "id": "n1",
                "address": "212.18.195.253",
                "remote_as": 9063,
                "description": "VSE-v4",
                "route_map_in": "bgp_in",
                "route_map_out": "bgp_out",
                "next_hop_self": True,
                "enabled": True,
            },
            {
                "id": "n2",
                "address": "2a02:5a0:ff00:902::1",
                "remote_as": 9063,
                "description": "VSE-v6",
                "route_map_out": "bgp6_out",
                "next_hop_self": True,
                "enabled": True,
            },
            {
                "id": "n3",
                "address": "212.82.33.174",
                "remote_as": 9067,
                "description": "TAL-v4",
                "next_hop_self": True,
                "enabled": True,
            },
            {
                "id": "n4",
                "address": "2a04:6c0::21ae",
                "remote_as": 9067,
                "description": "legacy defaults",
                "enabled": True,
            },
        ],
        "networks": [
            {"id": "bn1", "prefix": "212.82.32.0/21", "route_map": "bgp_out", "enabled": True},
            {"id": "bn2", "prefix": "2a04:6c0::/29", "route_map": "bgp6_out", "enabled": True},
        ],
        "redistribute": [
            {"id": "br1", "family": "ipv4", "source": "connected", "route_map": "bgp_in", "enabled": True}
        ],
    },
    "ospf": {
        "enabled": False,
        "router_id": "",
        "networks": [],
        "passive_interfaces": [],
        "redistribute": [],
        "area_filters": [],
    },
    "ospf6": {
        "enabled": False,
        "router_id": "",
        "interfaces": [],
        "redistribute": [],
        "area_filters": [],
    },
}

state = routing.normalize_routing(copy.deepcopy(RAW), IFACES)
by_name = {item["name"]: item for item in state["route_maps"]}
check(
    "inline prefix matches normalize with family and optional ge/le",
    by_name["bgp_in"]["family"] == "ipv4"
    and by_name["bgp_in"]["entries"][0]["match_prefix"] == "0.0.0.0/0"
    and by_name["bgp_in"]["entries"][0]["match_le"] == 24
    and by_name["bgp_in"]["entries"][0]["match_ge"] is None
    and by_name["bgp6_out"]["family"] == "ipv6"
    and by_name["rm_inline_list"]["entries"][0]["match_ge"] == 16
    and by_name["rm_inline_list"]["entries"][0]["match_le"] == 24
    and by_name["rm_inline_list"]["entries"][0]["match_community_list"] == "blackhole-vse",
    str(by_name),
)
check(
    "community-only route-map has no forced family",
    by_name["rm_community_any"]["family"] == "",
)
check(
    "next-hop-self normalizes as boolean with default false",
    state["bgp"]["neighbors"][0]["next_hop_self"] is True
    and state["bgp"]["neighbors"][1]["next_hop_self"] is True
    and state["bgp"]["neighbors"][3]["next_hop_self"] is False,
    str(state["bgp"]["neighbors"]),
)

text = routing.render_frr(state)
gen_in = routing._inline_prefix_list_name("bgp_in", 10)
gen_out_10 = routing._inline_prefix_list_name("bgp_out", 10)
gen_out_20 = routing._inline_prefix_list_name("bgp_out", 20)
gen_v6 = routing._inline_prefix_list_name("bgp6_out", 10)
gen_list = routing._inline_prefix_list_name("rm_inline_list", 10)
check(
    "inline prefix matches render deterministic internal prefix-lists",
    f"ip prefix-list {gen_in} seq 10 permit 0.0.0.0/0 le 24" in text
    and f"ip prefix-list {gen_out_10} seq 10 permit 212.82.32.0/21" in text
    and f"ip prefix-list {gen_out_20} seq 10 permit 194.180.14.0/24" in text
    and f"ipv6 prefix-list {gen_v6} seq 10 permit 2a04:6c0::/29" in text
    and f"ip prefix-list {gen_list} seq 10 permit 10.0.0.0/8 ge 16 le 24" in text,
    text,
)
check(
    "route-map sequences reference generated prefix-lists and community lists",
    f"route-map bgp_in permit 10\n match ip address prefix-list {gen_in}" in text
    and f"route-map bgp_out permit 10\n match ip address prefix-list {gen_out_10}" in text
    and f"route-map bgp_out permit 20\n match ip address prefix-list {gen_out_20}" in text
    and "route-map bgp_out permit 30\n match community blackhole-vse" in text
    and f"route-map bgp6_out permit 10\n match ipv6 address prefix-list {gen_v6}" in text
    and f"route-map rm_inline_list permit 10\n match ip address prefix-list {gen_list}\n match community blackhole-vse" in text,
    text,
)
check(
    "next-hop-self is rendered inside the matching address-family",
    " neighbor 212.18.195.253 activate\n  neighbor 212.18.195.253 next-hop-self\n"
    "  neighbor 212.18.195.253 route-map bgp_in in" in text
    and " neighbor 2a02:5a0:ff00:902::1 activate\n  neighbor 2a02:5a0:ff00:902::1 next-hop-self\n"
    "  neighbor 2a02:5a0:ff00:902::1 route-map bgp6_out out" in text
    and " neighbor 212.82.33.174 activate\n  neighbor 212.82.33.174 next-hop-self\n" in text
    and " neighbor 2a04:6c0::21ae next-hop-self" not in text,
    text,
)

# -------------------------------------------------- validation / families
def mutate_and_expect(name: str, fn) -> None:
    data = copy.deepcopy(RAW)
    fn(data)
    expect_error(name, lambda data=data: routing.normalize_routing(data, IFACES))


mutate_and_expect(
    "route-map rejects prefix-list and inline prefix together",
    lambda d: d["route_maps"][0]["entries"][0].update({"match_prefix_list": "pl_in24"}),
)
mutate_and_expect(
    "route-map rejects ge/le without inline prefix",
    lambda d: d["route_maps"][0]["entries"][0].update({"match_prefix": "", "match_le": 24}),
)
mutate_and_expect(
    "route-map rejects ge below prefix length",
    lambda d: d["route_maps"][4]["entries"][0].update({"match_ge": 7}),
)
mutate_and_expect(
    "route-map rejects le below prefix length",
    lambda d: d["route_maps"][4]["entries"][0].update({"match_le": 7}),
)
mutate_and_expect(
    "route-map rejects ge greater than le",
    lambda d: d["route_maps"][4]["entries"][0].update({"match_ge": 25}),
)
mutate_and_expect(
    "route-map rejects invalid inline prefix",
    lambda d: d["route_maps"][0]["entries"][0].update({"match_prefix": "not-a-net"}),
)
mutate_and_expect(
    "route-map rejects mixed IPv4/IPv6 prefix matches",
    lambda d: d["route_maps"][1]["entries"].append(
        {"seq": 40, "action": "permit", "match_prefix": "2a04:6c0::/29"}
    ),
)
mutate_and_expect(
    "route-map rejects wrong next-hop family for inline prefix",
    lambda d: d["route_maps"][0]["entries"][0].update({"set_next_hop": "fd00::1"}),
)
mutate_and_expect(
    "IPv4 route-map rejected on IPv6 neighbor",
    lambda d: d["bgp"]["neighbors"][1].update({"route_map_in": "bgp_in"}),
)
mutate_and_expect(
    "IPv6 route-map rejected on IPv4 neighbor",
    lambda d: d["bgp"]["neighbors"][0].update({"route_map_out": "bgp6_out"}),
)
mutate_and_expect(
    "IPv4 route-map rejected on IPv6 BGP network",
    lambda d: d["bgp"]["networks"][1].update({"route_map": "bgp_out"}),
)
mutate_and_expect(
    "IPv4 route-map rejected on IPv6 BGP redistribution",
    lambda d: d["bgp"]["redistribute"].append(
        {"id": "br9", "family": "ipv6", "source": "connected", "route_map": "bgp_out"}
    ),
)
mutate_and_expect(
    "IPv6 route-map rejected on OSPFv2 redistribution",
    lambda d: d["ospf"].update(
        {
            "enabled": True,
            "redistribute": [
                {"id": "or9", "source": "connected", "route_map": "bgp6_out"}
            ],
        }
    ),
)
mutate_and_expect(
    "IPv4 route-map rejected on OSPFv3 redistribution",
    lambda d: d["ospf6"].update(
        {
            "enabled": True,
            "redistribute": [
                {"id": "or69", "source": "connected", "route_map": "bgp_out"}
            ],
        }
    ),
)

community_ok = copy.deepcopy(RAW)
community_ok["bgp"]["neighbors"][1].update({"route_map_in": "rm_community_any"})
community_ok["bgp"]["neighbors"][0].update({"route_map_in": "rm_community_any"})
check(
    "community-only route-map can be applied to IPv4 and IPv6 neighbors",
    routing.normalize_routing(community_ok, IFACES)["bgp"]["neighbors"][0]["route_map_in"]
    == "rm_community_any"
    and routing.normalize_routing(community_ok, IFACES)["bgp"]["neighbors"][1]["route_map_in"]
    == "rm_community_any",
)

# Generated prefix-list name must not collide with user prefix lists.
collision = copy.deepcopy(RAW)
collision["prefix_lists"].append(
    {
        "name": routing._inline_prefix_list_name("bgp_in", 10),
        "family": "ipv4",
        "entries": [{"seq": 10, "action": "permit", "prefix": "192.0.2.0/24"}],
    }
)
expect_error(
    "generated inline prefix-list collision with user prefix-list rejected",
    lambda: routing.normalize_routing(collision, IFACES),
)

legacy = copy.deepcopy(RAW)
legacy["route_maps"][0]["entries"] = [{"seq": 10, "action": "permit", "match_prefix_list": "pl_in24"}]
legacy["bgp"]["neighbors"][0]["route_map_in"] = "bgp_in"
legacy["bgp"]["neighbors"][3].pop("next_hop_self", None)
legacy_state = routing.normalize_routing(legacy, IFACES)
check(
    "legacy route-map and neighbor state normalize with new defaults",
    legacy_state["route_maps"][0]["entries"][0]["match_prefix"] == ""
    and legacy_state["route_maps"][0]["entries"][0]["match_ge"] is None
    and legacy_state["route_maps"][0]["entries"][0]["match_le"] is None
    and legacy_state["bgp"]["neighbors"][3]["next_hop_self"] is False,
)

# -------------------------------------------------------- main/template/UI
config = load("config")
main_py = (APP / "main.py").read_text(encoding="utf-8")
template = (APP / "templates" / "routing.html").read_text(encoding="utf-8")
check("product version is 0.8.58", config.PRODUCT_VERSION == "0.8.58", config.PRODUCT_VERSION)
check(
    "main.py stores inline prefix match, sequence update/move and next-hop-self",
    '"match_prefix": str(form.get("match_prefix", "")).strip()' in main_py
    and '"match_ge": str(form.get("match_ge", "")).strip()' in main_py
    and '"match_le": str(form.get("match_le", "")).strip()' in main_py
    and '@app.post("/routing/route-map/seq/update")' in main_py
    and '@app.post("/routing/route-map/seq/move")' in main_py
    and main_py.count('"next_hop_self": form.get("next_hop_self") == "on"') == 2
    and 'edit_route_map_seq=edit_route_map_seq' in main_py,
)
check(
    "routing template exposes BGP filter fields, sequence edit/move and next-hop-self",
    'name="match_prefix"' in template
    and 'name="match_ge"' in template
    and 'name="match_le"' in template
    and "'/routing/route-map/seq/update'" in template
    and 'action="/routing/route-map/seq/move"' in template
    and template.count('name="next_hop_self"') == 2
    and "BGP-Filter (Route-Map) eingehend" in template
    and "BGP-Filter (Route-Map) ausgehend" in template
    and "Sequenz bearbeiten" in template
    and "next-hop-self" in template
    and template.count("<form") >= 20,
)
all_template_keys = set()
for item in sorted((APP / "templates").glob("*.html")):
    all_template_keys.update(i18n.extract_template_keys(item.read_text(encoding="utf-8")))
check(
    "all template keys including new BGP filter UI texts are translated",
    all(key in i18n_catalog.TEXT_EN for key in all_template_keys)
    and i18n_catalog.TEXT_EN.get("BGP-Filter (Route-Map) eingehend")
    == "BGP filter (route map) inbound"
    and i18n_catalog.TEXT_EN.get("Match Prefix (CIDR, optional; nicht mit Prefix-Liste kombinieren)")
    == "Match prefix (CIDR, optional; do not combine with prefix list)"
    and i18n_catalog.TEXT_EN.get("Sequenz nach oben") == "Move sequence up",
)

# --------------------------------------------------------------------- docs
changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
agenda = (REPO / "AGENDA.md").read_text(encoding="utf-8")
check(
    "changelog, READMEs, agenda, docs and wiki record Phase 89 / 0.8.58",
    "## 0.8.58" in changelog
    and "Phase 89" in changelog
    and "`0.8.58`" in (REPO / "README.md").read_text(encoding="utf-8")
    and "`0.8.58`" in (REPO / "README.en.md").read_text(encoding="utf-8")
    and "Phase 89" in agenda
    and "0.8.58" in agenda
    and all(
        "Phase 89" in (REPO / "docs" / name).read_text(encoding="utf-8")
        for name in ("ARCHITECTURE.md", "CAPABILITIES.md", "OPERATIONS.md")
    )
    and "Phase 89" in (REPO / "wiki" / "Routing-DE.md").read_text(encoding="utf-8")
    and "Phase 89" in (REPO / "wiki" / "Routing-EN.md").read_text(encoding="utf-8"),
)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 89 unit tests passed.")
