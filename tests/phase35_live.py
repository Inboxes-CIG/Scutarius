"""Live Phase 35 test: apply prefix-lists directly to BGP neighbors and OSPF/OSPFv3 areas.

Runs on fw01 against https://192.168.56.10:8443. Verifies WebGUI, FRR config/runtime
and restores the initial routing.json / frr.conf exactly in all cases.
"""

from __future__ import annotations

import base64
import http.cookiejar
import json
import os
import re
import ssl
import subprocess
import urllib.parse
import urllib.request
from pathlib import Path

BASE = "https://192.168.56.10:8443"
USER = "admin"
PASSWORD = os.environ.get("SCUTARIUS_ADMIN_PASSWORD", "")
if not PASSWORD:
    raise SystemExit("SCUTARIUS_ADMIN_PASSWORD ist nicht gesetzt")
ROUTING_JSON = "/etc/scutarius/routing.json"
FRR_CONF = "/etc/frr/frr.conf"

FAILURES: list[str] = []
INITIAL: dict[str, dict[str, str]] = {}


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def run(cmd: list[str], check_rc: bool = False, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check_rc and proc.returncode != 0:
        raise RuntimeError(f"{cmd}: rc={proc.returncode} out={proc.stdout[:400]} err={proc.stderr[:400]}")
    return proc


def sudo_read(path: str) -> str:
    return run(["sudo", "-n", "cat", path], check_rc=True).stdout


def sudo_write(path: str, text: str, mode: str, owner: str) -> None:
    data = base64.b64encode(text.encode("utf-8")).decode("ascii")
    run(
        [
            "sudo",
            "-n",
            "bash",
            "-c",
            f"printf '%s' '{data}' | base64 -d > {path} && chown {owner} {path} && chmod {mode} {path}",
        ],
        check_rc=True,
    )


def file_meta(path: str) -> tuple[str, str]:
    proc = run(["sudo", "-n", "stat", "-c", "%a %U:%G", path], check_rc=True)
    mode, owner = proc.stdout.strip().split(" ", 1)
    return mode, owner


def helper(action: str, timeout: int = 180) -> dict:
    proc = run(["sudo", "-n", "/usr/local/sbin/scutarius-root", action], timeout=timeout)
    try:
        data = json.loads(proc.stdout or "{}")
    except ValueError as exc:
        raise RuntimeError(f"helper {action}: invalid JSON: {proc.stdout[:300]} {proc.stderr[:300]}") from exc
    if proc.returncode != 0 or data.get("ok") is False:
        raise RuntimeError(f"helper {action}: {data.get('error') or data}")
    return data


def state() -> dict:
    return json.loads(sudo_read(ROUTING_JSON))


def frr_conf() -> str:
    return sudo_read(FRR_CONF)


class Gui:
    def __init__(self) -> None:
        self.jar = http.cookiejar.CookieJar()
        ctx = ssl._create_unverified_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx),
            urllib.request.HTTPCookieProcessor(self.jar),
        )
        self.csrf = ""

    def get(self, path: str) -> tuple[str, str]:
        with self.opener.open(BASE + path, timeout=60) as resp:
            return resp.geturl(), resp.read().decode("utf-8")

    def post(self, path: str, data: list[tuple[str, str]]) -> tuple[str, dict, str]:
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
        return final, urllib.parse.parse_qs(urllib.parse.urlsplit(final).query), html

    def login(self) -> None:
        final, _, _ = self.post("/login", [("username", USER), ("password", PASSWORD)])
        assert "/login" not in final, f"login failed: {final}"
        _, html = self.get("/routing")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def action(
        self,
        path: str,
        fields: dict[str, str | list[str]],
        expect_ok: bool = True,
        label: str = "",
    ) -> tuple[str, dict, str]:
        data: list[tuple[str, str]] = [("csrf", self.csrf)]
        for key, value in fields.items():
            if value is None:
                continue
            if isinstance(value, list):
                for item in value:
                    data.append((key, item))
            else:
                data.append((key, value))
        final, query, html = self.post(path, data)
        name = label or path
        if expect_ok:
            check(f"{name}: ok", bool(query.get("ok")) and not query.get("err"), final)
        else:
            check(
                f"{name}: abgelehnt",
                bool(query.get("err")) and not query.get("ok"),
                f"err={query.get('err')} final={final}",
            )
        return final, query, html


def cleanup() -> None:
    if not INITIAL:
        return
    try:
        info = INITIAL[ROUTING_JSON]
        sudo_write(ROUTING_JSON, info["text"], info["mode"], info["owner"])
        helper("routing-apply", timeout=120)
        print("Restored initial Phase 35 routing state.")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN cleanup failed: {exc}")


def main() -> int:
    for path in (ROUTING_JSON, FRR_CONF):
        mode, owner = file_meta(path)
        INITIAL[path] = {"text": sudo_read(path), "mode": mode, "owner": owner}
    initial_routing_text = INITIAL[ROUTING_JSON]["text"]
    initial_frr_text = INITIAL[FRR_CONF]["text"]
    initial_state = state()
    initial_prefixes = {p["name"] for p in initial_state.get("prefix_lists", [])}
    print("Phase 35 live test: Prefix-Listen fuer BGP in/out und OSPF/OSPFv3-Area-Filter")

    gui = Gui()
    gui.login()
    try:
        _, bgp_html = gui.get("/routing?tab=bgp")
        check(
            "BGP tab exposes direct prefix-list in/out selectors and guidance",
            'name="prefix_list_in"' in bgp_html
            and 'name="prefix_list_out"' in bgp_html
            and "Prefix-Liste eingehend" in bgp_html
            and "Prefix-Liste ausgehend" in bgp_html
            and "no bgp ebgp-requires-policy" in bgp_html,
        )
        _, ospf_html = gui.get("/routing?tab=ospf")
        check(
            "OSPF tab exposes Area-Filter forms for OSPFv2 and OSPFv3",
            'action="/routing/ospf/area-filter/add"' in ospf_html
            and 'action="/routing/ospf6/area-filter/add"' in ospf_html
            and "OSPFv2 Area-Filter" in ospf_html
            and "OSPFv3 Area-Filter" in ospf_html
            and "aus dieser Area in andere Areas" in ospf_html,
        )
        _, policies_html = gui.get("/routing?tab=policies")
        check(
            "Prefix-list overview explains where lists are applied",
            "Prefix-Listen anwenden" in policies_html
            and "BGP-Neighbors" in policies_html
            and "OSPF-/OSPFv3-Area-Filtern" in policies_html,
        )

        # Create three test prefix lists through the GUI.
        for name, family, entries, desc in (
            (
                "p35_allow_v4",
                "ipv4",
                "10 permit 203.0.113.0/24\n20 deny 0.0.0.0/0 le 32",
                "only public test prefix",
            ),
            (
                "p35_deny_private_v4",
                "ipv4",
                "10 deny 10.0.0.0/8 le 32\n20 deny 172.16.0.0/12 le 32\n"
                "30 deny 192.168.0.0/16 le 32\n40 permit 0.0.0.0/0 le 32",
                "hide RFC1918 from area 0",
            ),
            (
                "p35_ula_v6",
                "ipv6",
                "10 deny fc00::/7 le 128\n20 permit 2000::/3 le 128",
                "hide ULA from other areas",
            ),
        ):
            gui.action(
                "/routing/prefix-list/add",
                {"name": name, "family": family, "entries": entries, "desc": desc},
                label=f"Prefix-Liste {name} anlegen",
            )

        gui.action(
            "/routing/bgp/settings",
            {"enabled": "on", "asn": "65001", "router_id": "192.168.56.10"},
            label="BGP aktivieren",
        )
        gui.action(
            "/routing/bgp/neighbor/add",
            {
                "address": "192.0.2.2",
                "remote_as": "65002",
                "description": "P35 BGP filter test",
                "update_source": "",
                "password": "",
                "ebgp_multihop": "0",
                "prefix_list_in": "p35_deny_private_v4",
                "prefix_list_out": "p35_allow_v4",
                "route_map_in": "",
                "route_map_out": "",
                "enabled": "on",
            },
            label="BGP-Neighbor mit Prefix-Listen in/out anlegen",
        )
        conf = frr_conf()
        check(
            "FRR config applies prefix-lists inbound and outbound on IPv4 BGP neighbor",
            " address-family ipv4 unicast" in conf
            and "  neighbor 192.0.2.2 activate" in conf
            and "  neighbor 192.0.2.2 prefix-list p35_deny_private_v4 in" in conf
            and "  neighbor 192.0.2.2 prefix-list p35_allow_v4 out" in conf,
            conf,
        )
        neighbor = next(n for n in state()["bgp"]["neighbors"] if n["address"] == "192.0.2.2")
        check(
            "BGP neighbor state stores prefix_list_in/out",
            neighbor.get("prefix_list_in") == "p35_deny_private_v4"
            and neighbor.get("prefix_list_out") == "p35_allow_v4",
            str(neighbor),
        )
        _, edit_html = gui.get(f"/routing?tab=bgp&edit_neighbor={neighbor['id']}")
        check(
            "BGP neighbor edit form pre-selects prefix-list filters",
            'name="prefix_list_in"' in edit_html
            and 'name="prefix_list_out"' in edit_html
            and "p35_deny_private_v4" in edit_html
            and "p35_allow_v4" in edit_html,
        )

        # Update neighbor via edit form.
        gui.action(
            "/routing/bgp/neighbor/update",
            {
                "id": neighbor["id"],
                "address": "192.0.2.2",
                "remote_as": "65002",
                "description": "P35 BGP filter test updated",
                "update_source": "",
                "password": "",
                "clear_password": "",
                "ebgp_multihop": "0",
                "prefix_list_in": "p35_deny_private_v4",
                "prefix_list_out": "p35_allow_v4",
                "route_map_in": "",
                "route_map_out": "",
                "enabled": "on",
            },
            label="BGP-Neighbor Prefix-Listen bearbeiten",
        )
        check(
            "Updated BGP neighbor keeps prefix-list filters",
            "neighbor 192.0.2.2 prefix-list p35_allow_v4 out" in frr_conf()
            and "neighbor 192.0.2.2 description P35 BGP filter test updated" in frr_conf(),
        )

        gui.action(
            "/routing/bgp/neighbor/add",
            {
                "address": "2001:db8::2",
                "remote_as": "65002",
                "description": "P35 BGP v6 filter test",
                "update_source": "",
                "password": "",
                "ebgp_multihop": "0",
                "prefix_list_in": "",
                "prefix_list_out": "p35_ula_v6",
                "route_map_in": "",
                "route_map_out": "",
                "enabled": "on",
            },
            label="BGP-IPv6-Neighbor mit Prefix-Liste out anlegen",
        )
        conf = frr_conf()
        v6_block = conf.split(" address-family ipv6 unicast", 1)[-1].split(" exit-address-family", 1)[0]
        check(
            "FRR config applies IPv6 prefix-list inside IPv6 address-family",
            "neighbor 2001:db8::2 activate" in v6_block
            and "neighbor 2001:db8::2 prefix-list p35_ula_v6 out" in v6_block,
            v6_block,
        )

        before_mismatch = state()
        gui.action(
            "/routing/bgp/neighbor/add",
            {
                "address": "192.0.2.3",
                "remote_as": "65002",
                "prefix_list_out": "p35_ula_v6",
                "ebgp_multihop": "0",
                "enabled": "on",
            },
            expect_ok=False,
            label="BGP IPv4-Neighbor mit IPv6-Prefix-Liste (Familienfehler)",
        )
        check(
            "Rejected BGP family mismatch leaves routing state unchanged",
            state() == before_mismatch,
        )

        # OSPFv2 networks and area filters.
        gui.action(
            "/routing/ospf/settings",
            {"enabled": "on", "router_id": "192.168.56.10"},
            label="OSPFv2 aktivieren",
        )
        for prefix, area in (("198.51.100.0/24", "0.0.0.0"), ("198.51.101.0/24", "0.0.0.1")):
            gui.action(
                "/routing/ospf/network/add",
                {"prefix": prefix, "area": area, "enabled": "on"},
                label=f"OSPF-Network {prefix} Area {area}",
            )
        gui.action(
            "/routing/ospf/area-filter/add",
            {
                "area": "0.0.0.0",
                "direction": "out",
                "prefix_list": "p35_deny_private_v4",
                "desc": "private Netze nicht aus Area 0 annoncieren",
                "enabled": "on",
            },
            label="OSPFv2 Area-Filter Area 0 out anlegen",
        )
        gui.action(
            "/routing/ospf/area-filter/add",
            {
                "area": "0.0.0.1",
                "direction": "in",
                "prefix_list": "p35_allow_v4",
                "desc": "nur erlaubte Prefixe in Area 1",
                "enabled": "on",
            },
            label="OSPFv2 Area-Filter Area 1 in anlegen",
        )
        conf = frr_conf()
        check(
            "FRR OSPF config applies area filter-list prefix in/out",
            " area 0.0.0.0 filter-list prefix p35_deny_private_v4 out" in conf
            and " area 0.0.0.1 filter-list prefix p35_allow_v4 in" in conf,
            conf,
        )
        before_dup = state()
        gui.action(
            "/routing/ospf/area-filter/add",
            {
                "area": "0.0.0.0",
                "direction": "out",
                "prefix_list": "p35_allow_v4",
                "enabled": "on",
            },
            expect_ok=False,
            label="Doppelter OSPF-Area-Filter Area 0 out",
        )
        gui.action(
            "/routing/ospf/area-filter/add",
            {
                "area": "0.0.0.2",
                "direction": "out",
                "prefix_list": "p35_ula_v6",
                "enabled": "on",
            },
            expect_ok=False,
            label="OSPFv2-Area-Filter mit IPv6-Prefix-Liste (Familienfehler)",
        )
        check(
            "Rejected OSPF area filters leave routing state unchanged",
            state() == before_dup,
        )

        # OSPFv3 area filter.
        gui.action(
            "/routing/ospf6/settings",
            {"enabled": "on", "router_id": "192.168.56.10"},
            label="OSPFv3 aktivieren",
        )
        gui.action(
            "/routing/ospf6/area-filter/add",
            {
                "area": "0.0.0.0",
                "direction": "out",
                "prefix_list": "p35_ula_v6",
                "desc": "ULA nicht aus Area 0 annoncieren",
                "enabled": "on",
            },
            label="OSPFv3 Area-Filter Area 0 out anlegen",
        )
        conf = frr_conf()
        ospf6_block = conf.split("router ospf6", 1)[-1].split("!", 1)[0]
        check(
            "FRR OSPFv3 config applies area filter-list prefix out",
            " area 0.0.0.0 filter-list prefix p35_ula_v6 out" in ospf6_block,
            ospf6_block,
        )
        before_v3_bad = state()
        gui.action(
            "/routing/ospf6/area-filter/add",
            {
                "area": "0.0.0.1",
                "direction": "out",
                "prefix_list": "p35_allow_v4",
                "enabled": "on",
            },
            expect_ok=False,
            label="OSPFv3-Area-Filter mit IPv4-Prefix-Liste (Familienfehler)",
        )
        check(
            "Rejected OSPFv3 area filter leaves routing state unchanged",
            state() == before_v3_bad,
        )

        running = run(["sudo", "-n", "vtysh", "-c", "show running-config"], check_rc=True).stdout
        check(
            "Running FRR config contains BGP and OSPF area filter rules",
            "neighbor 192.0.2.2 prefix-list p35_deny_private_v4 in" in running
            and "neighbor 192.0.2.2 prefix-list p35_allow_v4 out" in running
            and "area 0.0.0.0 filter-list prefix p35_deny_private_v4 out" in running
            and "area 0.0.0.1 filter-list prefix p35_allow_v4 in" in running
            and "neighbor 2001:db8::2 prefix-list p35_ula_v6 out" in running,
            running[:3000],
        )
        status = helper("routing-status", timeout=30)
        check("FRR service active after applying filters", status.get("service") == "active", str(status))
    finally:
        cleanup()

    check(
        "routing.json restored exactly after live test",
        sudo_read(ROUTING_JSON) == initial_routing_text,
    )
    check(
        "frr.conf restored to initial config after live test",
        frr_conf() == initial_frr_text,
        frr_conf()[:800],
    )
    restored_names = {p["name"] for p in state().get("prefix_lists", [])}
    check(
        "pre-existing prefix lists preserved, test lists removed",
        initial_prefixes <= restored_names
        and not any(name.startswith("p35_") for name in restored_names),
        str(sorted(restored_names)),
    )
    restored_status = helper("routing-status", timeout=30)
    check(
        "FRR state matches restored routing config and no test filter rules remain",
        restored_status.get("service")
        == ("active" if restored_status.get("needed") else "inactive")
        and "p35_" not in frr_conf(),
    )

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 35 live tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
