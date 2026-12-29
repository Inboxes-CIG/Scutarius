"""Live Phase 4 test for routing (FRR), QoS (tc) and OSPF firewall rule support.

Run on fw01 against https://192.168.56.10:8443. Uses only the Python standard
library. Exercises CRUD via the WebGUI, verifies FRR/tc/nft runtime state,
cleans up via the GUI and restores routing.json/qos.json/filter-rules.json
if anything fails.

    python3 tests/phase4_live.py
"""

from __future__ import annotations

import base64
import http.cookiejar
import os
import json
import re
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request

BASE = "https://192.168.56.10:8443"
USER = "admin"
PASSWORD = os.environ.get("SCUTARIUS_ADMIN_PASSWORD", "")
if not PASSWORD:
    raise SystemExit("SCUTARIUS_ADMIN_PASSWORD ist nicht gesetzt")
ROUTING_JSON = "/etc/scutarius/routing.json"
QOS_JSON = "/etc/scutarius/qos.json"
FRR_CONF = "/etc/frr/frr.conf"
FRR_DAEMONS = "/etc/frr/daemons"

failures: list[str] = []
_initial: dict[str, object] = {}


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


def run(cmd: list[str], check_rc: bool = True) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
    if check_rc and proc.returncode != 0:
        raise RuntimeError(f"{cmd}: rc={proc.returncode} out={proc.stdout} err={proc.stderr}")
    return (proc.stdout or "") + (proc.stderr or "")


def sudo_read(path: str) -> str:
    return run(["sudo", "-n", "cat", path])


def sudo_write(path: str, text: str) -> None:
    data = base64.b64encode(text.encode("utf-8")).decode("ascii")
    run(["sudo", "-n", "bash", "-c", f"printf '%s' '{data}' | base64 -d > {path}"])


def state(name: str) -> dict:
    return json.loads(sudo_read(f"/etc/scutarius/{name}.json"))


def helper(action: str) -> dict:
    return json.loads(run(["sudo", "-n", "/usr/local/sbin/scutarius-root", action]))


class Gui:
    def __init__(self) -> None:
        jar = http.cookiejar.CookieJar()
        context = ssl._create_unverified_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context),
            urllib.request.HTTPCookieProcessor(jar),
        )
        self.csrf = ""

    def get(self, path: str) -> tuple[str, str]:
        with self.opener.open(BASE + path, timeout=30) as resp:
            return resp.geturl(), resp.read().decode("utf-8")

    def post(self, path: str, data: list[tuple[str, str]]) -> tuple[str, dict[str, list[str]], str]:
        body = urllib.parse.urlencode(data).encode("utf-8")
        req = urllib.request.Request(
            BASE + path,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with self.opener.open(req, timeout=180) as resp:
            final = resp.geturl()
            html = resp.read().decode("utf-8")
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(final).query)
        return final, query, html

    def login(self) -> None:
        final, _, _ = self.post("/login", [("username", USER), ("password", PASSWORD)])
        assert "/login" not in final, f"login failed: {final}"
        _, html = self.get("/routing")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF meta token missing"
        self.csrf = match.group(1)

    def action(
        self,
        path: str,
        fields: dict[str, str | list[str]],
        expect_ok: bool = True,
        label: str = "",
    ) -> tuple[str, dict[str, list[str]], str]:
        data: list[tuple[str, str]] = [("csrf", self.csrf)]
        for key, value in fields.items():
            if isinstance(value, list):
                for item in value:
                    data.append((key, item))
            else:
                data.append((key, value))
        final, query, html = self.post(path, data)
        name = label or path
        if expect_ok:
            check(f"{name}: ok", bool(query.get("ok")) and not query.get("err"), f"{final}")
        else:
            check(
                f"{name}: abgelehnt mit Fehlermeldung",
                bool(query.get("err")) and not query.get("ok"),
                f"{final}",
            )
        return final, query, html


def force_restore() -> None:
    if not _initial:
        return
    try:
        sudo_write(ROUTING_JSON, json.dumps(_initial["routing"], indent=2) + "\n")
        sudo_write(QOS_JSON, json.dumps(_initial["qos"], indent=2) + "\n")
        run(["sudo", "-n", "chown", "scutarius:scutarius", ROUTING_JSON, QOS_JSON])
        run(["sudo", "-n", "chmod", "600", ROUTING_JSON, QOS_JSON])
        helper("routing-apply")
        helper("qos-apply")
        if "filters" in _initial:
            sudo_write("/etc/scutarius/filter-rules.json", json.dumps(_initial["filters"], indent=2) + "\n")
            run(["sudo", "-n", "chown", "scutarius:scutarius", "/etc/scutarius/filter-rules.json"])
            run(["sudo", "-n", "chmod", "600", "/etc/scutarius/filter-rules.json"])
            helper("firewall-apply")
        print("Restored initial routing/qos/filter state.")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN force_restore failed: {exc}")


def wait_for(predicate, timeout: float = 8.0, interval: float = 0.5) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return bool(predicate())


def frr_conf() -> str:
    return sudo_read(FRR_CONF)


def main() -> int:
    initial_routing = state("routing")
    initial_qos = state("qos")
    initial_filters = state("filter-rules")
    initial_frr = frr_conf()
    _initial.update(routing=initial_routing, qos=initial_qos, filters=initial_filters, frr=initial_frr)

    gui = Gui()
    gui.login()
    print("Phase 4 live test: routing (FRR) + QoS (tc)")

    # ------------------------------------------------------------ Static routes
    gui.action(
        "/routing/static/add",
        {"prefix": "192.0.2.0/24", "via": "fd00::1", "distance": "10", "enabled": "on"},
        expect_ok=False,
        label="Statische Route mit Familien-Mismatch",
    )
    check(
        "Statische Route Mismatch aendert State nicht",
        state("routing") == initial_routing,
    )

    gui.action(
        "/routing/static/add",
        {
            "prefix": "192.0.2.0/24",
            "via": "192.168.56.1",
            "distance": "10",
            "desc": "P4-TEST v4",
            "enabled": "on",
        },
        label="Statische IPv4-Route anlegen",
    )
    static_v4 = next(r for r in state("routing")["static_routes"] if r["desc"] == "P4-TEST v4")
    conf = frr_conf()
    check("FRR-Config enthaelt IPv4-Static", "ip route 192.0.2.0/24 192.168.56.1 10" in conf)
    check(
        "Kernel installiert IPv4-Static",
        wait_for(
            lambda: bool(
                re.search(
                    r"^192\.0\.2\.0/24\b.*\bvia 192\.168\.56\.1\b",
                    run(["ip", "-4", "route", "show"]),
                    re.M,
                )
            )
        ),
        run(["ip", "-4", "route", "show"]),
    )
    gui.action(
        "/routing/static/update",
        {
            "id": static_v4["id"],
            "prefix": "192.0.2.0/24",
            "via": "192.168.56.1",
            "distance": "20",
            "desc": "P4-TEST v4 upd",
            "enabled": "on",
        },
        label="Statische IPv4-Route bearbeiten",
    )
    check("FRR-Config enthaelt aktualisierte Distanz", "ip route 192.0.2.0/24 192.168.56.1 20" in frr_conf())

    gui.action(
        "/routing/static/add",
        {
            "prefix": "fd00:beef::/64",
            "via": "fd00:88::2",
            "distance": "15",
            "desc": "P4-TEST v6",
            "enabled": "on",
        },
        label="Statische IPv6-Route anlegen",
    )
    static_v6 = next(r for r in state("routing")["static_routes"] if r["desc"] == "P4-TEST v6")
    check("FRR-Config enthaelt IPv6-Static", "ipv6 route fd00:beef::/64 fd00:88::2 15" in frr_conf())
    check(
        "Kernel installiert IPv6-Static",
        wait_for(
            lambda: bool(
                re.search(
                    r"^fd00:beef::/64\b.*\bvia fd00:88::2\b",
                    run(["ip", "-6", "route", "show"]),
                    re.M,
                )
            )
        ),
        run(["ip", "-6", "route", "show"]),
    )

    # ------------------------------------------------------------- Prefix lists
    gui.action(
        "/routing/prefix-list/add",
        {
            "name": "p4pl4",
            "family": "ipv4",
            "desc": "P4 prefix v4",
            "entries": "10 permit 10.99.0.0/16 le 24\n20 deny 0.0.0.0/0 le 32",
        },
        label="Prefix-Liste IPv4 anlegen",
    )
    check("FRR-Config enthaelt Prefix-Liste p4pl4", "ip prefix-list p4pl4 seq 10 permit 10.99.0.0/16 le 24" in frr_conf())
    gui.action(
        "/routing/prefix-list/add",
        {"name": "p4pl6", "family": "ipv6", "desc": "P4 prefix v6", "entries": "10 permit fd00:99::/64 le 96"},
        label="Prefix-Liste IPv6 anlegen",
    )
    check("FRR-Config enthaelt Prefix-Liste p4pl6", "ipv6 prefix-list p4pl6 seq 10 permit fd00:99::/64 le 96" in frr_conf())
    before_invalid = state("routing")
    gui.action(
        "/routing/prefix-list/add",
        {"name": "p4bad", "family": "ipv4", "entries": "10 permit 10.0.0.0/8 ge 24 le 16"},
        expect_ok=False,
        label="Prefix-Liste ge>le",
    )
    check("Ungueltige Prefix-Liste aendert State nicht", state("routing") == before_invalid)

    # ---------------------------------------------------------- Community lists
    gui.action(
        "/routing/community-list/add",
        {"name": "p4cl", "type": "standard", "desc": "P4 comm std", "entries": "65001:999\nno-export"},
        label="Community-Liste standard anlegen",
    )
    check(
        "FRR-Config enthaelt Community-Liste standard",
        "bgp community-list standard p4cl permit 65001:999" in frr_conf()
        and "bgp community-list standard p4cl permit no-export" in frr_conf(),
    )
    gui.action(
        "/routing/community-list/add",
        {"name": "p4clx", "type": "expanded", "desc": "P4 comm exp", "entries": "^65002:.*$"},
        label="Community-Liste expanded anlegen",
    )
    check(
        "FRR-Config enthaelt Community-Liste expanded",
        "bgp community-list expanded p4clx permit ^65002:.*$" in frr_conf(),
    )

    # --------------------------------------------------------------- Route-Maps
    gui.action(
        "/routing/route-map/add",
        {"name": "p4rm4", "desc": "P4 route-map v4"},
        label="Route-Map p4rm4 anlegen",
    )
    check("Leere Route-Map wird nicht gerendert", "route-map p4rm4" not in frr_conf())
    gui.action(
        "/routing/route-map/seq/add",
        {
            "map_name": "p4rm4",
            "seq": "10",
            "action": "permit",
            "match_prefix_list": "p4pl4",
            "match_community_list": "p4cl",
            "set_local_pref": "150",
            "set_metric": "50",
            "set_community": "65002:100, 65002:200",
            "set_next_hop": "192.168.56.1",
        },
        label="Route-Map p4rm4 Sequenz 10",
    )
    conf = frr_conf()
    for expected in (
        "route-map p4rm4 permit 10",
        "match ip address prefix-list p4pl4",
        "match community p4cl",
        "set local-preference 150",
        "set metric 50",
        "set community 65002:100 65002:200",
        "set ip next-hop 192.168.56.1",
    ):
        check(f"Route-Map p4rm4 enthaelt: {expected}", expected in conf)
    gui.action(
        "/routing/route-map/add",
        {"name": "p4rm6", "desc": "P4 route-map v6"},
        label="Route-Map p4rm6 anlegen",
    )
    gui.action(
        "/routing/route-map/seq/add",
        {
            "map_name": "p4rm6",
            "seq": "10",
            "action": "permit",
            "match_prefix_list": "p4pl6",
            "set_local_pref": "120",
            "set_community": "65002:300",
            "set_community_additive": "on",
            "set_next_hop": "fd00:88::2",
        },
        label="Route-Map p4rm6 Sequenz 10",
    )
    conf = frr_conf()
    for expected in (
        "route-map p4rm6 permit 10",
        "match ipv6 address prefix-list p4pl6",
        "set community 65002:300 additive",
        "set ipv6 next-hop global fd00:88::2",
    ):
        check(f"Route-Map p4rm6 enthaelt: {expected}", expected in conf)

    # Referential integrity: lists are used by route-map entries
    before_ref = state("routing")
    gui.action("/routing/prefix-list/delete", {"name": "p4pl4"}, expect_ok=False, label="Prefix-Liste in Benutzung loeschen")
    gui.action("/routing/community-list/delete", {"name": "p4cl"}, expect_ok=False, label="Community-Liste in Benutzung loeschen")
    check(
        "Referenzierte Listen bleiben erhalten",
        state("routing") == before_ref,
        json.dumps(state("routing"))[:500],
    )

    # ----------------------------------------------------------------------- BGP
    gui.action(
        "/routing/bgp/settings",
        {"enabled": "on", "asn": "65001", "router_id": "192.168.56.10"},
        label="BGP aktivieren",
    )
    conf = frr_conf()
    check("FRR-Config enthaelt router bgp", "router bgp 65001" in conf and "bgp router-id 192.168.56.10" in conf)
    gui.action(
        "/routing/bgp/neighbor/add",
        {
            "address": "192.0.2.2",
            "remote_as": "65002",
            "description": "P4 v4 peer",
            "update_source": "lan0",
            "password": "p4secretpass",
            "ebgp_multihop": "2",
            "route_map_in": "p4rm4",
            "route_map_out": "p4rm4",
            "enabled": "on",
        },
        label="BGP-Neighbor IPv4 anlegen",
    )
    peer_v4 = next(n for n in state("routing")["bgp"]["neighbors"] if n["address"] == "192.0.2.2")
    conf = frr_conf()
    for expected in (
        "neighbor 192.0.2.2 remote-as 65002",
        "neighbor 192.0.2.2 description P4 v4 peer",
        "neighbor 192.0.2.2 update-source lan0",
        "neighbor 192.0.2.2 password p4secretpass",
        "neighbor 192.0.2.2 ebgp-multihop 2",
        "address-family ipv4 unicast",
        "neighbor 192.0.2.2 activate",
        "neighbor 192.0.2.2 route-map p4rm4 in",
        "neighbor 192.0.2.2 route-map p4rm4 out",
    ):
        check(f"BGP v4-Neighbor enthaelt: {expected}", expected in conf)
    _, edit_html = gui.get("/routing?tab=bgp&edit_neighbor=" + urllib.parse.quote(peer_v4["id"]))
    check("BGP-Passwort erscheint nicht im Edit-Formular", "p4secretpass" not in edit_html)
    gui.action(
        "/routing/bgp/neighbor/update",
        {
            "id": peer_v4["id"],
            "address": "192.0.2.2",
            "remote_as": "65002",
            "description": "P4 v4 peer upd",
            "update_source": "lan0",
            "password": "",
            "ebgp_multihop": "2",
            "route_map_in": "p4rm4",
            "route_map_out": "p4rm4",
            "enabled": "on",
        },
        label="BGP-Neighbor IPv4 bearbeiten (Passwort bleibt)",
    )
    check(
        "BGP-Passwort bleibt bei leerem Feld erhalten",
        "neighbor 192.0.2.2 password p4secretpass" in frr_conf()
        and "neighbor 192.0.2.2 description P4 v4 peer upd" in frr_conf(),
    )
    gui.action(
        "/routing/bgp/neighbor/add",
        {
            "address": "fd00:56::11",
            "remote_as": "65003",
            "description": "P4 v6 peer",
            "route_map_in": "p4rm6",
            "enabled": "on",
        },
        label="BGP-Neighbor IPv6 anlegen",
    )
    conf = frr_conf()
    for expected in (
        "address-family ipv6 unicast",
        "neighbor fd00:56::11 activate",
        "neighbor fd00:56::11 route-map p4rm6 in",
    ):
        check(f"BGP v6-Config enthaelt: {expected}", expected in conf)
    before_dup = state("routing")
    gui.action(
        "/routing/bgp/neighbor/add",
        {"address": "192.0.2.2", "remote_as": "65002", "enabled": "on"},
        expect_ok=False,
        label="Doppelter BGP-Neighbor",
    )
    check("Doppelter BGP-Neighbor aendert State nicht", state("routing") == before_dup)

    gui.action(
        "/routing/bgp/network/add",
        {"prefix": "192.168.56.0/24", "route_map": "p4rm4", "enabled": "on"},
        label="BGP-Network IPv4",
    )
    gui.action(
        "/routing/bgp/network/add",
        {"prefix": "fd00:88::/64", "enabled": "on"},
        label="BGP-Network IPv6",
    )
    gui.action(
        "/routing/bgp/redistribute/add",
        {"family": "ipv4", "source": "connected", "route_map": "p4rm4", "enabled": "on"},
        label="BGP-Redistribution ipv4 connected",
    )
    gui.action(
        "/routing/bgp/redistribute/add",
        {"family": "ipv4", "source": "static", "enabled": "on"},
        label="BGP-Redistribution ipv4 static",
    )
    gui.action(
        "/routing/bgp/redistribute/add",
        {"family": "ipv6", "source": "connected", "route_map": "p4rm6", "enabled": "on"},
        label="BGP-Redistribution ipv6 connected",
    )
    before_rm_use = state("routing")
    gui.action("/routing/route-map/delete", {"name": "p4rm4"}, expect_ok=False, label="Route-Map in Benutzung loeschen")
    gui.action("/routing/route-map/seq/delete", {"map_name": "p4rm4", "seq": "10"}, expect_ok=False, label="Letzte Route-Map-Sequenz in Benutzung loeschen")
    check(
        "Referenzierte Route-Map bleibt erhalten",
        state("routing") == before_rm_use,
        json.dumps(state("routing"))[:500],
    )
    conf = frr_conf()
    for expected in (
        "network 192.168.56.0/24 route-map p4rm4",
        "network fd00:88::/64",
        "redistribute connected route-map p4rm4",
        "redistribute static",
        "redistribute connected route-map p4rm6",
    ):
        check(f"BGP-Config enthaelt: {expected}", expected in conf)

    # --------------------------------------------------------------- OSPF/OSPFv3
    gui.action(
        "/routing/ospf/settings",
        {"enabled": "on", "router_id": "192.168.56.10", "passive_interfaces": ["br0"]},
        label="OSPFv2 aktivieren",
    )
    conf = frr_conf()
    check("FRR-Config enthaelt router ospf", "router ospf" in conf and "ospf router-id 192.168.56.10" in conf)
    check("FRR-Config enthaelt OSPF passive br0", "passive-interface br0" in conf)
    gui.action(
        "/routing/ospf/network/add",
        {"prefix": "192.168.56.0/24", "area": "0.0.0.0", "enabled": "on"},
        label="OSPFv2-Network anlegen",
    )
    conf = frr_conf()
    check("FRR-Config enthaelt OSPF-Network", "network 192.168.56.0/24 area 0.0.0.0" in conf)
    before_bad_ospf = state("routing")
    gui.action(
        "/routing/ospf/network/add",
        {"prefix": "10.99.0.0/16", "area": "999.1.1.1", "enabled": "on"},
        expect_ok=False,
        label="OSPFv2-Network ungueltige Area",
    )
    check("Ungueltige OSPF-Area aendert State nicht", state("routing") == before_bad_ospf)
    gui.action(
        "/routing/ospf/redistribute/add",
        {"source": "connected", "route_map": "p4rm4", "enabled": "on"},
        label="OSPFv2-Redistribution connected",
    )
    check("FRR-Config enthaelt OSPF-Redistribution", "redistribute connected route-map p4rm4" in frr_conf())

    gui.action(
        "/routing/ospf6/settings",
        {"enabled": "on", "router_id": "192.168.56.10"},
        label="OSPFv3 aktivieren",
    )
    gui.action(
        "/routing/ospf6/interface/add",
        {"name": "br0", "area": "0.0.0.0", "cost": "10", "passive": "on", "enabled": "on"},
        label="OSPFv3-Interface br0",
    )
    gui.action(
        "/routing/ospf6/interface/add",
        {"name": "vxlan100", "area": "0.0.0.0", "cost": "0", "enabled": "on"},
        label="OSPFv3-Interface vxlan100",
    )
    gui.action(
        "/routing/ospf6/redistribute/add",
        {"source": "connected", "route_map": "p4rm6", "enabled": "on"},
        label="OSPFv3-Redistribution connected",
    )
    conf = frr_conf()
    for expected in (
        "router ospf6",
        "ospf6 router-id 192.168.56.10",
        "interface br0",
        "ipv6 ospf6 area 0.0.0.0",
        "ipv6 ospf6 cost 10",
        "ipv6 ospf6 passive",
        "interface vxlan100",
        "redistribute connected route-map p4rm6",
    ):
        check(f"OSPFv3-Config enthaelt: {expected}", expected in conf)
    check(
        "vtysh validiert laufende FRR-Config",
        run(["sudo", "-n", "vtysh", "-C", "-f", FRR_CONF], check_rc=False) == "",
        run(["sudo", "-n", "vtysh", "-C", "-f", FRR_CONF], check_rc=False),
    )

    # Live status
    status = helper("routing-status")
    check("routing-status ok", bool(status.get("ok")) and status.get("service") == "active")
    check(
        "BGP-Summary zeigt Test-Peer",
        "192.0.2.2" in status["outputs"].get("bgp_summary", ""),
        status["outputs"].get("bgp_summary", "")[:400],
    )
    check(
        "BGP IPv6-Summary zeigt Test-Peer",
        "fd00:56::11" in status["outputs"].get("bgp_v6_summary", ""),
        status["outputs"].get("bgp_v6_summary", "")[:400],
    )
    # GET /routing directly for the status sections
    final, html = gui.get("/routing")
    check(
        "Routing-GUI rendert aktive Objekte",
        "192.0.2.2" in html and "fd00:56::11" in html and "p4rm4" in html,
    )

    # -------------------------------------------- Firewall-Freigabe OSPF (Proto 89)
    gui.action(
        "/firewall/filter/add",
        {
            "chain": "input",
            "action": "accept",
            "proto": "ospf",
            "source": "192.168.56.0/24",
            "iif": "lan0",
            "desc": "P4TEST OSPF",
            "enabled": "on",
        },
        label="OSPF-Filterregel (IP-Protokoll 89) anlegen",
    )
    ospf_rule = next(r for r in state("filter-rules") if r.get("desc") == "P4TEST OSPF")
    nft_input = run(["sudo", "-n", "nft", "list", "chain", "inet", "fw", "input"])
    check(
        "nft INPUT erlaubt OSPF IP-Protokoll 89",
        bool(
            re.search(
                r'iifname "lan0" ip saddr 192\.168\.56\.0/24 meta l4proto (ospf|89) accept comment "P4TEST OSPF"',
                nft_input,
            )
        ),
        nft_input,
    )
    before_bad_filter = state("filter-rules")
    gui.action(
        "/firewall/filter/add",
        {
            "chain": "input",
            "action": "accept",
            "proto": "ospf",
            "source": "192.168.56.0/24",
            "dport": "89",
            "desc": "P4TEST bad",
            "enabled": "on",
        },
        expect_ok=False,
        label="OSPF-Filterregel mit Port",
    )
    check("Ungueltige OSPF-Filterregel aendert State nicht", state("filter-rules") == before_bad_filter)
    _, fw_html = gui.get("/firewall")
    check(
        "Firewall-Formular bietet OSPF-Protokoll an",
        'value="ospf"' in fw_html and "OSPF/OSPFv3 (IP-Protokoll 89)" in fw_html,
    )

    # --------------------------------------------------------------------- QoS
    gui.action(
        "/qos/interface/add",
        {"interface": "vxlan100", "enabled": "on", "egress_kbps": "10000", "ingress_kbps": "2000"},
        label="QoS vxlan100 anlegen",
    )
    q_iface = next(i for i in state("qos")["interfaces"] if i["interface"] == "vxlan100")
    qdiscs = run(["tc", "qdisc", "show", "dev", "vxlan100"])
    check("tc HTB root auf vxlan100", "qdisc htb 1: root" in qdiscs, qdiscs)
    check("tc fq_codel Default-Klasse auf vxlan100", "fq_codel" in qdiscs, qdiscs)
    check("tc ingress qdisc auf vxlan100", "qdisc ingress ffff:" in run(["tc", "qdisc", "show", "dev", "vxlan100"]), qdiscs)
    ingress_filters = run(["tc", "filter", "show", "dev", "vxlan100", "parent", "ffff:"])
    check(
        "tc Ingress-Police 2000kbit",
        bool(re.search(r"police\s+\S+\s+rate (2000kbit|2Mbit)\b", ingress_filters)),
        ingress_filters,
    )

    gui.action(
        "/qos/class/add",
        {
            "interface_id": q_iface["id"],
            "name": "default",
            "priority": "0",
            "rate_kbps": "6000",
            "ceil_kbps": "10000",
            "match_src": "",
            "match_dst": "",
        },
        label="QoS-Klasse default",
    )
    gui.action(
        "/qos/class/add",
        {
            "interface_id": q_iface["id"],
            "name": "lanclass",
            "priority": "1",
            "rate_kbps": "2000",
            "ceil_kbps": "8000",
            "match_src": "192.168.56.0/24",
            "match_dst": "",
        },
        label="QoS-Klasse lanclass",
    )
    classes = run(["tc", "class", "show", "dev", "vxlan100"])
    check(
        "tc HTB Klassen 1:10 (default) und 1:20 (lanclass)",
        "class htb 1:10" in classes
        and "class htb 1:20" in classes
        and bool(re.search(r"class htb 1:20[^\n]*ceil (8000Kbit|8Mbit)", classes)),
        classes,
    )
    filters = run(["tc", "filter", "show", "dev", "vxlan100"])
    check(
        "tc Flower Filter src 192.168.56.0/24",
        "src_ip 192.168.56.0/24" in filters and "1:20" in filters,
        filters,
    )
    qdiscs = run(["tc", "qdisc", "show", "dev", "vxlan100"])
    check("tc fq_codel Leaf-Qdiscs 10: und 20:", "qdisc fq_codel 10: parent 1:10" in qdiscs and "qdisc fq_codel 20: parent 1:20" in qdiscs, qdiscs)

    before_qos = state("qos")
    gui.action(
        "/qos/class/add",
        {
            "interface_id": q_iface["id"],
            "name": "toobig",
            "priority": "2",
            "rate_kbps": "5000",
            "ceil_kbps": "9000",
            "match_src": "",
            "match_dst": "",
        },
        expect_ok=False,
        label="QoS-Klasse Summe > Egress",
    )
    check("Ungueltige QoS-Klasse aendert State nicht", state("qos") == before_qos)
    classes = run(["tc", "class", "show", "dev", "vxlan100"])
    check("Ungueltige QoS-Klasse aendert tc nicht", "1:30" not in classes)

    lan_class = next(c for c in state("qos")["interfaces"][0]["classes"] if c["name"] == "lanclass")
    gui.action(
        "/qos/class/update",
        {
            "interface_id": q_iface["id"],
            "class_id": lan_class["id"],
            "name": "lanclass",
            "priority": "3",
            "rate_kbps": "2000",
            "ceil_kbps": "9000",
            "match_src": "192.168.56.0/24",
            "match_dst": "10.99.0.0/16",
        },
        label="QoS-Klasse lanclass bearbeiten",
    )
    filters = run(["tc", "filter", "show", "dev", "vxlan100"])
    check(
        "tc Flower Filter aktualisiert (src+dst)",
        "src_ip 192.168.56.0/24" in filters and "dst_ip 10.99.0.0/16" in filters,
        filters,
    )
    runtime = helper("qos-runtime")
    check("qos-runtime ok/aktiv", bool(runtime.get("ok")) and runtime.get("service") == "active")

    gui.action(
        "/qos/interface/update",
        {"id": q_iface["id"], "enabled": "on", "egress_kbps": "12000", "ingress_kbps": "3000"},
        label="QoS vxlan100 bearbeiten",
    )
    ingress_filters = run(["tc", "filter", "show", "dev", "vxlan100", "parent", "ffff:"])
    check(
        "tc Ingress-Police aktualisiert auf 3000kbit",
        bool(re.search(r"police\s+\S+\s+rate (3000kbit|3Mbit)\b", ingress_filters)),
        ingress_filters,
    )

    # ------------------------------------------------------- GUI cleanup (reverse)
    # Remove BGP/OSPF references before policies
    for neighbor in list(state("routing")["bgp"]["neighbors"]):
        gui.action("/routing/bgp/neighbor/delete", {"id": neighbor["id"]}, label=f"BGP-Neighbor {neighbor['address']} entfernen")
    for network in list(state("routing")["bgp"]["networks"]):
        gui.action("/routing/bgp/network/delete", {"id": network["id"]}, label=f"BGP-Network {network['prefix']} entfernen")
    for redist in list(state("routing")["bgp"]["redistribute"]):
        gui.action("/routing/bgp/redistribute/delete", {"id": redist["id"]}, label=f"BGP-Redistribution {redist['family']}/{redist['source']} entfernen")
    gui.action(
        "/routing/bgp/settings",
        {
            "asn": str(initial_routing["bgp"]["asn"]),
            "router_id": initial_routing["bgp"]["router_id"],
            **({"enabled": "on"} if initial_routing["bgp"]["enabled"] else {}),
        },
        label="BGP-Einstellungen zuruecksetzen",
    )
    for network in list(state("routing")["ospf"]["networks"]):
        gui.action("/routing/ospf/network/delete", {"id": network["id"]}, label=f"OSPF-Network {network['prefix']} entfernen")
    for redist in list(state("routing")["ospf"]["redistribute"]):
        gui.action("/routing/ospf/redistribute/delete", {"id": redist["id"]}, label=f"OSPF-Redistribution {redist['source']} entfernen")
    gui.action(
        "/routing/ospf/settings",
        {
            "router_id": initial_routing["ospf"]["router_id"],
            "passive_interfaces": list(initial_routing["ospf"]["passive_interfaces"]),
            **({"enabled": "on"} if initial_routing["ospf"]["enabled"] else {}),
        },
        label="OSPFv2-Einstellungen zuruecksetzen",
    )
    for iface in list(state("routing")["ospf6"]["interfaces"]):
        gui.action("/routing/ospf6/interface/delete", {"id": iface["id"]}, label=f"OSPFv3-Interface {iface['name']} entfernen")
    for redist in list(state("routing")["ospf6"]["redistribute"]):
        gui.action("/routing/ospf6/redistribute/delete", {"id": redist["id"]}, label=f"OSPFv3-Redistribution {redist['source']} entfernen")
    gui.action(
        "/routing/ospf6/settings",
        {
            "router_id": initial_routing["ospf6"]["router_id"],
            **({"enabled": "on"} if initial_routing["ospf6"]["enabled"] else {}),
        },
        label="OSPFv3-Einstellungen zuruecksetzen",
    )
    for rm in list(state("routing")["route_maps"]):
        for entry in list(rm["entries"]):
            gui.action("/routing/route-map/seq/delete", {"map_name": rm["name"], "seq": str(entry["seq"])}, label=f"Route-Map {rm['name']} Seq {entry['seq']} entfernen")
        gui.action("/routing/route-map/delete", {"name": rm["name"]}, label=f"Route-Map {rm['name']} entfernen")
    for cl in list(state("routing")["community_lists"]):
        gui.action("/routing/community-list/delete", {"name": cl["name"]}, label=f"Community-Liste {cl['name']} entfernen")
    for pl in list(state("routing")["prefix_lists"]):
        gui.action("/routing/prefix-list/delete", {"name": pl["name"]}, label=f"Prefix-Liste {pl['name']} entfernen")
    for route in list(state("routing")["static_routes"]):
        gui.action("/routing/static/delete", {"id": route["id"]}, label=f"Statische Route {route['prefix']} entfernen")

    for item in list(state("qos")["interfaces"]):
        gui.action("/qos/interface/delete", {"id": item["id"]}, label=f"QoS {item['interface']} entfernen")

    gui.action("/firewall/filter/delete", {"id": ospf_rule["id"]}, label="OSPF-Test-Filterregel entfernen")
    check(
        "nft INPUT ohne OSPF-Testregel",
        "P4TEST OSPF" not in run(["sudo", "-n", "nft", "list", "chain", "inet", "fw", "input"]),
    )

    # Restore initial JSON exactly if an empty-field normalization left a difference
    final_routing = state("routing")
    final_qos = state("qos")
    check("Routing-State nach Cleanup wie initial", final_routing == initial_routing, json.dumps(final_routing)[:500])
    check("QoS-State nach Cleanup wie initial", final_qos == initial_qos, json.dumps(final_qos)[:500])
    check(
        "Filter-State nach Cleanup wie initial",
        state("filter-rules") == initial_filters,
        json.dumps(state("filter-rules"))[:500],
    )
    check(
        "FRR-Config nach Cleanup wie initial",
        frr_conf() == initial_frr,
        frr_conf()[:400],
    )
    check(
        "Kernel-Testrouten entfernt",
        "192.0.2.0/24" not in run(["ip", "-4", "route", "show"])
        and "fd00:beef::/64" not in run(["ip", "-6", "route", "show"]),
    )
    check(
        "tc-QoS auf vxlan100 zurueckgesetzt",
        "qdisc noqueue" in run(["tc", "qdisc", "show", "dev", "vxlan100"])
        and "qdisc htb" not in run(["tc", "qdisc", "show", "dev", "vxlan100"]),
    )
    restored_status = helper("routing-status")
    check(
        "FRR service state matches restored routing configuration",
        restored_status.get("service")
        == ("active" if restored_status.get("needed") else "inactive"),
        str(restored_status.get("needed")) + "/" + str(restored_status.get("service")),
    )

    print()
    if failures:
        force_restore()
        print(f"FAILURES ({len(failures)}): " + "; ".join(failures))
        return 1
    print("All Phase 4 live tests passed.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"FATAL: {type(exc).__name__}: {exc}")
        force_restore()
        failures.append(f"FATAL {exc}")
        raise SystemExit(1)
