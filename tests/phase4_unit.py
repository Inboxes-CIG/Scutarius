"""Phase 4 unit tests: routing/FRR state+renderer and QoS/tc renderer."""

from __future__ import annotations

import sys
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))

import qos  # noqa: E402
import routing  # noqa: E402

failures: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    if condition:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


def expect_error(name: str, fn, exc_type) -> None:
    try:
        fn()
    except exc_type as exc:
        check(name, True, str(exc))
    else:
        check(name, False, f"kein {exc_type.__name__}")


IFACES = ["wan0", "lan0", "br0", "lan0.20", "vxlan100"]

# ------------------------------------------------------------------ routing
empty = routing.normalize_routing(routing.default_routing(), IFACES)
empty_text = routing.render_frr(empty)
check(
    "empty FRR config renders header",
    "frr version 10.5" in empty_text and "router bgp" not in empty_text,
)
check("routing normalize returns defaults", empty["bgp"]["enabled"] is False and empty["static_routes"] == [])

routing_raw = {
    "static_routes": [
        {"id": "s1", "prefix": "192.0.2.0/24", "via": "192.168.56.1", "distance": 10, "desc": "TEST-NET", "enabled": True},
        {"id": "s2", "prefix": "fd00:dead::/64", "via": "fd00:56::1", "distance": 20, "enabled": False},
    ],
    "prefix_lists": [
        {
            "name": "pl_v4",
            "family": "ipv4",
            "entries": [
                {"seq": 20, "action": "deny", "prefix": "0.0.0.0/0", "le": 32},
                {"seq": 10, "action": "permit", "prefix": "10.0.0.0/8", "ge": 16, "le": 24},
            ],
        },
        {"name": "pl_v6", "family": "ipv6", "entries": [{"seq": 10, "action": "permit", "prefix": "fd00:88::/64", "le": 96}]},
    ],
    "community_lists": [
        {"name": "cl_std", "type": "standard", "entries": ["65001:100", "no-export"]},
        {"name": "cl_exp", "type": "expanded", "entries": ["^65001:.*$"]},
        {"name": "cl_peer", "type": "standard", "entries": ["65002:200"]},
    ],
    "route_maps": [
        {
            "name": "rm_peer",
            "entries": [
                {
                    "seq": 10,
                    "action": "permit",
                    "match_prefix_list": "pl_v4",
                    "match_community_list": "cl_std",
                    "set_local_pref": 200,
                    "set_metric": 50,
                    "set_community": "65001:200, 65001:300",
                    "set_community_additive": True,
                    "set_next_hop": "192.168.56.1",
                }
            ],
        },
        {
            "name": "rm_v6",
            "entries": [
                {
                    "seq": 10,
                    "action": "permit",
                    "match_prefix_list": "pl_v6",
                    "set_local_pref": 150,
                    "set_next_hop": "fd00:56::1",
                }
            ],
        },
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
                "description": "peer4",
                "update_source": "lan0",
                "password": "bgpsecret",
                "ebgp_multihop": 2,
                "route_map_in": "rm_peer",
                "route_map_out": "rm_peer",
                "enabled": True,
            },
            {
                "id": "n2",
                "address": "fd00:56::11",
                "remote_as": 65002,
                "description": "peer6",
                "route_map_in": "rm_v6",
                "enabled": True,
            },
        ],
        "networks": [
            {"id": "bn1", "prefix": "192.168.56.0/24", "route_map": "rm_peer", "enabled": True},
            {"id": "bn2", "prefix": "fd00:88::/64", "enabled": True},
        ],
        "redistribute": [
            {"id": "br1", "family": "ipv4", "source": "connected", "route_map": "rm_peer", "enabled": True},
            {"id": "br2", "family": "ipv6", "source": "static", "enabled": True},
        ],
    },
    "ospf": {
        "enabled": True,
        "router_id": "192.168.56.10",
        "networks": [
            {"id": "on1", "prefix": "192.168.56.0/24", "area": "0.0.0.0", "enabled": True},
            {"id": "on2", "prefix": "192.168.88.0/24", "area": "0.0.0.1", "enabled": True},
        ],
        "passive_interfaces": ["br0"],
        "redistribute": [
            {"id": "or1", "source": "connected", "route_map": "rm_peer", "enabled": True},
            {"id": "or2", "source": "static", "enabled": True},
        ],
    },
    "ospf6": {
        "enabled": True,
        "router_id": "192.168.56.10",
        "interfaces": [
            {"id": "o61", "name": "br0", "area": "0.0.0.0", "cost": 10, "passive": True, "enabled": True},
        ],
        "redistribute": [
            {"id": "o6r1", "source": "connected", "route_map": "rm_v6", "enabled": True},
        ],
    },
}
norm = routing.normalize_routing(routing_raw, IFACES)
check(
    "prefix list entries sorted by seq",
    [entry["seq"] for entry in norm["prefix_lists"][0]["entries"]] == [10, 20],
)
check(
    "route-map community tokens normalized",
    norm["route_maps"][0]["entries"][0]["set_community"] == ["65001:200", "65001:300"],
)
check(
    "BGP neighbor families derived",
    norm["bgp"]["neighbors"][0]["family"] == "ipv4" and norm["bgp"]["neighbors"][1]["family"] == "ipv6",
)
frr = routing.render_frr(norm)
for expected in [
    "ip prefix-list pl_v4 seq 10 permit 10.0.0.0/8 ge 16 le 24",
    "ip prefix-list pl_v4 seq 20 deny 0.0.0.0/0 le 32",
    "ipv6 prefix-list pl_v6 seq 10 permit fd00:88::/64 le 96",
    "bgp community-list standard cl_std permit 65001:100",
    "bgp community-list expanded cl_exp permit ^65001:.*$",
    "route-map rm_peer permit 10",
    " match ip address prefix-list pl_v4",
    " match community cl_std",
    " set local-preference 200",
    " set metric 50",
    " set community 65001:200 65001:300 additive",
    " set ip next-hop 192.168.56.1",
    " match ipv6 address prefix-list pl_v6",
    " set ipv6 next-hop global fd00:56::1",
    "ip route 192.0.2.0/24 192.168.56.1 10",
    "router bgp 65001",
    " bgp router-id 192.168.56.10",
    " no bgp ebgp-requires-policy",
    " neighbor 192.168.56.11 remote-as 65002",
    " neighbor 192.168.56.11 update-source lan0",
    " neighbor 192.168.56.11 password bgpsecret",
    " neighbor 192.168.56.11 ebgp-multihop 2",
    " address-family ipv4 unicast",
    "  network 192.168.56.0/24 route-map rm_peer",
    "  redistribute connected route-map rm_peer",
    "  neighbor 192.168.56.11 activate",
    "  neighbor 192.168.56.11 route-map rm_peer in",
    " address-family ipv6 unicast",
    "  network fd00:88::/64",
    "  redistribute static",
    "  neighbor fd00:56::11 activate",
    "router ospf",
    " network 192.168.56.0/24 area 0.0.0.0",
    " passive-interface br0",
    " redistribute connected route-map rm_peer",
    "router ospf6",
    "interface br0",
    " ipv6 ospf6 area 0.0.0.0",
    " ipv6 ospf6 cost 10",
    " ipv6 ospf6 passive",
]:
    check(f"FRR render contains: {expected[:48]}", expected in frr, frr)
check("disabled static IPv6 route omitted", "fd00:dead::/64" not in frr)


def route_error(name, mutate, fn=None):
    raw = routing.normalize_routing(routing_raw, IFACES) if False else None
    import copy as _copy

    data = _copy.deepcopy(routing_raw)
    mutate(data)
    call = fn or (lambda: routing.normalize_routing(data, IFACES))
    expect_error(name, call, routing.RoutingError)


route_error("static route prefix/via family mismatch rejected", lambda d: d["static_routes"][0].update({"via": "fd00::1"}))
route_error("prefix-list ge > le rejected", lambda d: d["prefix_lists"][0]["entries"][1].update({"ge": 25}))
route_error("prefix-list wrong family rejected", lambda d: d["prefix_lists"][1]["entries"][0].update({"prefix": "10.0.0.0/8"}))
route_error("prefix-list duplicate seq rejected", lambda d: d["prefix_lists"][0]["entries"][0].update({"seq": 10}))
route_error("community invalid token rejected", lambda d: d["community_lists"][0]["entries"].append("99999:1"))
route_error("expanded community whitespace rejected", lambda d: d["community_lists"][1]["entries"].append("a b"))
route_error("route-map unknown prefix-list rejected", lambda d: d["route_maps"][0]["entries"][0].update({"match_prefix_list": "missing"}))
route_error("route-map unknown community-list rejected", lambda d: d["route_maps"][0]["entries"][0].update({"match_community_list": "missing"}))
route_error("route-map next-hop family mismatch rejected", lambda d: d["route_maps"][0]["entries"][0].update({"set_next_hop": "fd00::1"}))
route_error("BGP duplicate neighbor rejected", lambda d: d["bgp"]["neighbors"][1].update({"address": "192.168.56.11"}))
route_error("BGP unknown route-map rejected", lambda d: d["bgp"]["neighbors"][0].update({"route_map_out": "missing"}))
route_error("BGP redistribute wrong family source rejected", lambda d: d["bgp"]["redistribute"][0].update({"source": "ospf6"}))
route_error("BGP duplicate redistribute rejected", lambda d: d["bgp"]["redistribute"].append({"family": "ipv4", "source": "connected"}))
route_error("OSPF invalid area rejected", lambda d: d["ospf"]["networks"][0].update({"area": "999.1.1.1"}))
route_error("OSPF6 unknown interface rejected", lambda d: d["ospf6"]["interfaces"][0].update({"name": "nosuch0"}))
route_error("OSPF6 bad cost rejected", lambda d: d["ospf6"]["interfaces"][0].update({"cost": 70000}))
route_error(
    "route-map with no entries referenced rejected",
    lambda d: (
        d["route_maps"].append({"name": "rm_empty", "entries": []}),
        d["bgp"]["networks"][0].update({"route_map": "rm_empty"}),
    ),
)

# ---------------------------------------------------------------------- QoS
empty_q = qos.normalize_qos(qos.default_qos(), IFACES + ["wg0"])
empty_script = qos.render_qos_script(empty_q, IFACES + ["wg0"])
check(
    "empty QoS script resets server interfaces",
    all(f'reset_qdisc "{name}"' in empty_script for name in ["wan0", "lan0", "br0", "lan0.20", "vxlan100"]) and "tc qdisc replace" not in empty_script,
)
qos_raw = {
    "interfaces": [
        {
            "id": "q1",
            "interface": "wan0",
            "enabled": True,
            "egress_kbps": 50000,
            "ingress_kbps": 100000,
            "classes": [
                {"id": "c1", "name": "default", "priority": 0, "rate_kbps": 20000, "ceil_kbps": 50000, "match_src": "", "match_dst": ""},
                {"id": "c2", "name": "lan", "priority": 1, "rate_kbps": 10000, "ceil_kbps": 30000, "match_src": "192.168.56.0/24", "match_dst": ""},
                {"id": "c3", "name": "v6net", "priority": 2, "rate_kbps": 5000, "ceil_kbps": 10000, "match_src": "fd00:88::/64", "match_dst": "fd00:100::/64"},
            ],
        },
        {"id": "q2", "interface": "lan0", "enabled": False, "egress_kbps": 0, "ingress_kbps": 5000, "classes": []},
        {"id": "q3", "interface": "vxlan100", "enabled": True, "egress_kbps": 10000, "ingress_kbps": 0, "classes": []},
    ]
}
qnorm = qos.normalize_qos(qos_raw, IFACES + ["wg0"])
qscript = qos.render_qos_script(qnorm, IFACES + ["wg0"])
for expected in [
    'reset_qdisc "wan0"',
    'reset_qdisc "wg0"',
    'tc qdisc replace dev "wan0" root handle 1: htb default 10 r2q 10',
    'tc class add dev "wan0" parent 1: classid 1:1 htb rate 50000kbit ceil 50000kbit',
    'tc class add dev "wan0" parent 1:1 classid 1:10 htb rate 20000kbit ceil 50000kbit prio 0',
    'tc class add dev "wan0" parent 1:1 classid 1:20 htb rate 10000kbit ceil 30000kbit prio 1',
    'tc qdisc add dev "wan0" parent 1:10 handle 10: fq_codel',
    'tc filter add dev "wan0" parent 1: protocol ip prio 1 flower src_ip 192.168.56.0/24 classid 1:20',
    'tc filter add dev "wan0" parent 1: protocol ipv6 prio 2 flower src_ip fd00:88::/64 dst_ip fd00:100::/64 classid 1:30',
    'tc qdisc add dev "wan0" handle ffff: ingress',
    'tc filter add dev "wan0" parent ffff: protocol all prio 1 u32 match u32 0 0 police rate 100000kbit burst 187k drop flowid :1',
    'tc qdisc replace dev "vxlan100" root handle 1: htb default 10 r2q 10',
]:
    check(f"QoS script contains: {expected[:52]}", expected in qscript, qscript)
check("disabled QoS interface not configured", 'htb default 10' not in qscript.split('reset_qdisc "lan0"')[1].split('reset_qdisc "vxlan100"')[0] and 'tc qdisc replace dev "lan0"' not in qscript)


def qos_error(name, mutate):
    import copy as _copy

    data = _copy.deepcopy(qos_raw)
    mutate(data)
    expect_error(name, lambda: qos.normalize_qos(data, IFACES + ["wg0"]), qos.QosError)


qos_error("QoS enabled with zero rates rejected", lambda d: d["interfaces"][2].update({"egress_kbps": 0, "ingress_kbps": 0}))
qos_error("QoS classes without egress rejected", lambda d: d["interfaces"][2].update({"egress_kbps": 0, "classes": [{"name": "x", "rate_kbps": 1000, "ceil_kbps": 1000}]}))
qos_error("QoS duplicate default class rejected", lambda d: d["interfaces"][0]["classes"][1].update({"match_src": ""}))
qos_error("QoS no default class rejected", lambda d: d["interfaces"][0]["classes"][0].update({"match_src": "10.0.0.0/8"}))
qos_error("QoS sum of class rates > egress rejected", lambda d: d["interfaces"][0]["classes"][0].update({"rate_kbps": 45000, "ceil_kbps": 50000}))
qos_error("QoS ceil > egress rejected", lambda d: d["interfaces"][0]["classes"][1].update({"ceil_kbps": 60000}))
qos_error("QoS ceil < rate rejected", lambda d: d["interfaces"][0]["classes"][1].update({"ceil_kbps": 5000}))
qos_error("QoS mixed source/dest families rejected", lambda d: d["interfaces"][0]["classes"][1].update({"match_dst": "fd00:100::/64"}))
qos_error("QoS unique interface enforced", lambda d: d["interfaces"].append({"interface": "wan0", "enabled": True, "egress_kbps": 1000, "ingress_kbps": 0, "classes": []}))
qos_proto_raw = {
    "interfaces": [
        {
            "id": "q1",
            "interface": "wan0",
            "enabled": True,
            "egress_kbps": 50000,
            "ingress_kbps": 0,
            "classes": [
                {"id": "c1", "name": "default", "rate_kbps": 30000, "ceil_kbps": 50000},
                {"id": "c2", "name": "web", "rate_kbps": 10000, "ceil_kbps": 40000, "match_src": "192.168.56.0/24", "match_proto": "tcp", "match_dport": "443"},
            ],
        }
    ]
}
qos_proto = qos.normalize_qos(qos_proto_raw, IFACES + ["wg0"])
qos_proto_script = qos.render_qos_script(qos_proto, IFACES + ["wg0"])
check(
    "QoS protocol/port flower filter rendered",
    'tc filter add dev "wan0" parent 1: protocol ip prio 1 flower src_ip 192.168.56.0/24 ip_proto tcp dst_port 443 classid 1:20' in qos_proto_script,
    qos_proto_script,
)
expect_error("QoS ports need tcp/udp/sctp", lambda: qos.normalize_qos({"interfaces": [{**qos_proto_raw["interfaces"][0], "classes": [qos_proto_raw["interfaces"][0]["classes"][0], {**qos_proto_raw["interfaces"][0]["classes"][1], "match_proto": "icmp"}]}]}, IFACES + ["wg0"]), qos.QosError)

print()
if failures:
    print("FAILURES:", ", ".join(failures))
    raise SystemExit(1)
print("All Phase 4 unit tests passed.")
