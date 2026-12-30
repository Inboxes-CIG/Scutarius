"""Phase 21 unit tests: WireGuard split tunnel networks/DNS + multiple interfaces."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))

import configbackup as cfg  # noqa: E402
import migrations  # noqa: E402
import rules  # noqa: E402
import wireguard as wg  # noqa: E402

failures: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


def expect_error(name: str, fn) -> None:
    try:
        fn()
    except wg.WireGuardError as exc:
        check(name, True, str(exc))
    else:
        check(name, False, "kein WireGuardError")


KEY_A = "A" * 42 + "E="
KEY_B = "B" * 42 + "E="
KEY_PSK = "C" * 42 + "E="
CFG = {
    "lan_net": "192.168.56.0/24",
    "ipsec_pool": "10.20.0.0/24",
    "wg_net": "10.10.0.0/24",
    "wg_port": 51820,
    "wg_endpoint": "192.168.56.10",
}
RAW_INTERFACES = [
    {"name": "wg0", "port": 51820, "network": "10.10.0.0/24", "endpoint": "192.168.56.10", "enabled": True},
    {"name": "wg1", "port": 51821, "network": "10.11.0.0/24", "endpoint": "vpn.example.org", "enabled": True},
]
RAW_PEERS = [
    {
        "id": "peer00000001",
        "name": "Laptop",
        "interface": "wg0",
        "address": "10.10.0.2/32",
        "pubkey": KEY_A,
        "private": KEY_B,
        "preshared": KEY_PSK,
        "full_tunnel": True,
        "created": 100,
    },
    {
        "id": "peer00000002",
        "name": "Handy",
        "interface": "wg1",
        "address": "10.11.0.2/32",
        "pubkey": KEY_A,
        "private": KEY_B,
        "preshared": "",
        "full_tunnel": False,
        "allowed_ips": ["192.168.56.0/24"],
        "dns": ["192.168.56.10", "fd00:88::1"],
        "created": 200,
    },
]

# --------------------------------------------------------- networks and DNS
check("parse_networks normalizes + dedups", wg.parse_networks("192.168.56.7/24, 10.0.0.0/8 192.168.56.0/24") == ["192.168.56.0/24", "10.0.0.0/8"])
expect_error("split default IPv4 rejected", lambda: wg.parse_networks("0.0.0.0/0"))
expect_error("split default IPv6 rejected", lambda: wg.parse_networks("::/0"))
expect_error("invalid network rejected", lambda: wg.parse_networks("not-a-net"))
expect_error("too many networks rejected", lambda: wg.parse_networks([f"10.{i}.0.0/24" for i in range(33)]))
check("split defaults LAN + interface network", wg.build_split_routes("", CFG, RAW_INTERFACES[1]) == ["192.168.56.0/24", "10.11.0.0/24"])
check(
    "split manual networks + auto wg network",
    wg.build_split_routes("192.168.56.0/24, 172.16.0.0/12", CFG, RAW_INTERFACES[1])
    == ["192.168.56.0/24", "172.16.0.0/12", "10.11.0.0/24"],
)
check("split broader network covers wg network", wg.build_split_routes("10.0.0.0/8", CFG, RAW_INTERFACES[1]) == ["10.0.0.0/8"])
check("parse_dns normalizes + dedups", wg.parse_dns("192.168.56.10, 1.1.1.1 192.168.56.10") == ["192.168.56.10", "1.1.1.1"])
expect_error("invalid DNS rejected", lambda: wg.parse_dns("dns.example"))
expect_error("unspecified DNS rejected", lambda: wg.parse_dns("0.0.0.0"))
expect_error("multicast DNS rejected", lambda: wg.parse_dns("224.0.0.251"))
expect_error("too many DNS rejected", lambda: wg.parse_dns([f"1.1.1.{i}" for i in range(9)]))

# --------------------------------------------------------------- interfaces
check("default state has wg0 from cfg", wg.default_state(CFG) == {"version": 2, "interfaces": [{"name": "wg0", "port": 51820, "network": "10.10.0.0/24", "endpoint": "192.168.56.10", "enabled": True}], "peers": []})
legacy_peer = {
    "id": "legacy000001", "name": "Alt-Peer", "address": "10.10.0.5/32",
    "pubkey": KEY_A, "private": KEY_B, "preshared": "", "full_tunnel": False, "created": 10,
}
legacy = wg.normalize_state({"peers": [legacy_peer]}, CFG)
check(
    "legacy state upgraded to v2 with wg0 + peer defaults",
    legacy["version"] == 2
    and legacy["interfaces"][0]["name"] == "wg0"
    and legacy["peers"][0]["interface"] == "wg0"
    and legacy["peers"][0]["allowed_ips"] == []
    and legacy["peers"][0]["dns"] == [],
    str(legacy),
)
state = wg.normalize_state({"interfaces": RAW_INTERFACES, "peers": RAW_PEERS}, CFG)
check(
    "multi-interface state normalized",
    [i["name"] for i in state["interfaces"]] == ["wg0", "wg1"]
    and len(state["peers"]) == 2
    and state["peers"][1]["interface"] == "wg1"
    and state["peers"][1]["allowed_ips"] == ["192.168.56.0/24"]
    and state["peers"][1]["dns"] == ["192.168.56.10", "fd00:88::1"],
    str(state),
)
check("interface lookup", wg.find_interface(state, "wg1")["port"] == 51821 and wg.find_interface(state, "wg9") is None)
check("peers_for_interface", [p["name"] for p in wg.peers_for_interface(state, "wg1")] == ["Handy"])
check("allocate address wg0 skips server and used", wg.allocate_address(state, "wg0") == "10.10.0.3/32")
check("allocate address wg1 independent network", wg.allocate_address(state, "wg1") == "10.11.0.3/32")
check("allocate address unknown interface", wg.allocate_address(state, "wg9") is None)

suggested = wg.suggest_interface(state, CFG)
check(
    "suggest next interface name/port/network",
    suggested["name"] == "wg2" and suggested["port"] == 51822 and suggested["network"] == "10.10.1.0/24"
    and suggested["endpoint"] == "192.168.56.10",
    str(suggested),
)
expect_error("invalid interface name rejected", lambda: wg.normalize_state({"interfaces": [{"name": "wg0", "port": 51820, "network": "10.10.0.0/24", "endpoint": "x.example"}, {"name": "tun0", "port": 51821, "network": "10.11.0.0/24", "endpoint": "x.example"}]}, CFG))
expect_error("duplicate interface name rejected", lambda: wg.normalize_state({"interfaces": [{"name": "wg0", "port": 51820, "network": "10.10.0.0/24", "endpoint": "x.example"}, {"name": "wg0", "port": 51821, "network": "10.11.0.0/24", "endpoint": "x.example"}]}, CFG))
expect_error("duplicate port rejected", lambda: wg.normalize_state({"interfaces": [{"name": "wg0", "port": 51820, "network": "10.10.0.0/24", "endpoint": "x.example"}, {"name": "wg1", "port": 51820, "network": "10.11.0.0/24", "endpoint": "x.example"}]}, CFG))
expect_error("overlapping wg networks rejected", lambda: wg.normalize_state({"interfaces": [{"name": "wg0", "port": 51820, "network": "10.10.0.0/24", "endpoint": "x.example"}, {"name": "wg1", "port": 51821, "network": "10.10.0.128/25", "endpoint": "x.example"}]}, CFG))
expect_error("overlap with LAN rejected", lambda: wg.normalize_state({"interfaces": [{"name": "wg0", "port": 51820, "network": "192.168.56.0/25", "endpoint": "x.example"}]}, CFG))
legacy_pool_state = wg.normalize_state({"interfaces": [{"name": "wg0", "port": 51820, "network": "10.20.0.128/25", "endpoint": "x.example"}]}, CFG)
check(
    "legacy ipsec_pool config no longer reserves WireGuard networks",
    legacy_pool_state["interfaces"][0]["network"] == "10.20.0.128/25"
    and wg.suggest_interface({"interfaces": [{"name": "wg0", "port": 51820, "network": "10.20.0.0/24", "endpoint": "x.example"}]}, CFG)["network"] == "10.10.1.0/24",
)
expect_error("IPv6 interface network rejected", lambda: wg.normalize_state({"interfaces": [{"name": "wg0", "port": 51820, "network": "fd00:1::/64", "endpoint": "x.example"}]}, CFG))
expect_error("too small network rejected", lambda: wg.normalize_state({"interfaces": [{"name": "wg0", "port": 51820, "network": "10.10.0.0/31", "endpoint": "x.example"}]}, CFG))
expect_error("invalid endpoint rejected", lambda: wg.normalize_state({"interfaces": [{"name": "wg0", "port": 51820, "network": "10.10.0.0/24", "endpoint": "bad host!"}]}, CFG))
missing_wg0 = wg.normalize_state({"interfaces": [{"name": "wg1", "port": 51821, "network": "10.11.0.0/24", "endpoint": "x.example"}], "peers": []}, CFG)
check("wg0 auto-added when missing", [i["name"] for i in missing_wg0["interfaces"]] == ["wg0", "wg1"])

base_raw = {"interfaces": RAW_INTERFACES, "peers": [RAW_PEERS[0]]}
expect_error("peer unknown interface rejected", lambda: wg.normalize_state({**base_raw, "peers": [{**RAW_PEERS[0], "interface": "wg9"}]}, CFG))
expect_error("peer address outside interface network rejected", lambda: wg.normalize_state({**base_raw, "peers": [{**RAW_PEERS[0], "address": "10.11.0.5/32"}]}, CFG))
expect_error("peer server address rejected", lambda: wg.normalize_state({**base_raw, "peers": [{**RAW_PEERS[0], "address": "10.10.0.1/32"}]}, CFG))
expect_error("peer non-/32 address rejected", lambda: wg.normalize_state({**base_raw, "peers": [{**RAW_PEERS[0], "address": "10.10.0.5/24"}]}, CFG))
expect_error("peer network address rejected", lambda: wg.normalize_state({**base_raw, "peers": [{**RAW_PEERS[0], "address": "10.10.0.0/32"}]}, CFG))
expect_error("duplicate peer address rejected", lambda: wg.normalize_state({**base_raw, "peers": [RAW_PEERS[0], {**RAW_PEERS[0], "id": "peer00000009"}]}, CFG))
expect_error("duplicate peer id rejected", lambda: wg.normalize_state({**base_raw, "peers": [RAW_PEERS[0], {**RAW_PEERS[0], "address": "10.10.0.6/32"}]}, CFG))
expect_error("bad peer key rejected", lambda: wg.normalize_state({**base_raw, "peers": [{**RAW_PEERS[0], "pubkey": "bad"}]}, CFG))
expect_error("bad peer psk rejected", lambda: wg.normalize_state({**base_raw, "peers": [{**RAW_PEERS[0], "preshared": "bad"}]}, CFG))

# ------------------------------------------------------------ server rendering
iface0 = state["interfaces"][0]
iface1 = state["interfaces"][1]
rendered = wg.render_interface_conf(iface1, state["peers"], KEY_A)
check(
    "wg1 interface config: server address, port, only wg1 peer",
    "[Interface]" in rendered["conf"]
    and "Address = 10.11.0.1/24" in rendered["conf"]
    and "ListenPort = 51821" in rendered["conf"]
    and f"PrivateKey = {KEY_A}" in rendered["conf"]
    and "AllowedIPs = 10.11.0.2/32" in rendered["conf"]
    and "10.10.0.2/32" not in rendered["conf"]
    and rendered["peers"] == 1
    and "Address =" not in rendered["fast"],
    rendered["conf"],
)
check("wg0 interface config server address", "Address = 10.10.0.1/24" in wg.render_interface_conf(iface0, state["peers"], KEY_B)["conf"])

# -------------------------------------------------------------- client config
conf_full = wg.client_config(state["peers"][0], CFG, iface0, KEY_A)
check(
    "full tunnel client config",
    "AllowedIPs = 0.0.0.0/0, ::/0" in conf_full
    and "DNS = 1.1.1.1" in conf_full
    and "Endpoint = 192.168.56.10:51820" in conf_full
    and f"PublicKey = {KEY_A}" in conf_full
    and f"PresharedKey = {KEY_PSK}" in conf_full,
    conf_full,
)
conf_split = wg.client_config(state["peers"][1], CFG, iface1, KEY_A)
check(
    "split tunnel client config: manual networks + auto wg net + DNS + interface endpoint",
    "AllowedIPs = 192.168.56.0/24, 10.11.0.0/24" in conf_split
    and "DNS = 192.168.56.10, fd00:88::1" in conf_split
    and "Endpoint = vpn.example.org:51821" in conf_split,
    conf_split,
)
legacy_split = {**legacy_peer, "full_tunnel": False, "interface": "wg0", "dns": [], "allowed_ips": []}
conf_legacy = wg.client_config(legacy_split, CFG, iface0, KEY_A)
check(
    "legacy split tunnel defaults LAN + wg net + DNS 1.1.1.1",
    "AllowedIPs = 192.168.56.0/24, 10.10.0.0/24" in conf_legacy and "DNS = 1.1.1.1" in conf_legacy,
    conf_legacy,
)
check("summary", wg.summary(state) == {"interfaces": 2, "interfaces_enabled": 2, "peers": 2})

# ------------------------------------------------------------ firewall helper
fw_cfg = {**CFG, "wg_interfaces": [{"name": "wg0", "network": "10.10.0.0/24", "port": 51820}, {"name": "wg1", "network": "10.11.0.0/24", "port": 51821}]}
check(
    "firewall helper lists multiple WG interfaces",
    [i["name"] for i in rules.wg_interfaces(fw_cfg)] == ["wg0", "wg1"]
    and rules._wg_nat_sources(fw_cfg) == "192.168.56.0/24, 10.10.0.0/24, 10.11.0.0/24",
)

# ----------------------------------------------------------------- migration
check("CURRENT_SCHEMA >= 21", migrations.CURRENT_SCHEMA >= 21)
for archive in ("wireguard/wg1.conf", "wireguard/wg1.key", "wireguard/wg1.pub"):
    check(f"backup allows {archive}", cfg.is_allowed_archive_path(archive))
    check(f"restore allows {archive}", cfg.is_restore_path(archive))
check("wg1 conf/key sensibel, pub nicht", cfg.classify_sensitive("wireguard/wg1.conf") is True
      and cfg.classify_sensitive("wireguard/wg1.key") is True
      and cfg.classify_sensitive("wireguard/wg1.pub") is False)
check("wireguard archive category system", cfg.category("wireguard/wg1.conf") == "system")
with tempfile.TemporaryDirectory(prefix="scutarius-p21-mig-") as tmp:
    state_dir = Path(tmp)
    (state_dir / "schema.json").write_text(json.dumps({"version": 20}), encoding="utf-8")
    (state_dir / "config.json").write_text(json.dumps(CFG), encoding="utf-8")
    (state_dir / "wireguard.json").write_text(json.dumps({"peers": [legacy_peer]}), encoding="utf-8")
    version = migrations.ensure_current(state_dir)
    mig = json.loads((state_dir / "wireguard.json").read_text(encoding="utf-8"))
    check(
        "migration v21 upgrades legacy wireguard state",
        version == migrations.CURRENT_SCHEMA and mig["version"] == 2
        and mig["interfaces"][0]["name"] == "wg0" and mig["peers"][0]["interface"] == "wg0",
        str(mig),
    )
with tempfile.TemporaryDirectory(prefix="scutarius-p21-mig-v2-") as tmp:
    state_dir = Path(tmp)
    existing = wg.normalize_state({"interfaces": RAW_INTERFACES, "peers": RAW_PEERS}, CFG)
    (state_dir / "schema.json").write_text(json.dumps({"version": 20}), encoding="utf-8")
    (state_dir / "wireguard.json").write_text(json.dumps(existing), encoding="utf-8")
    version = migrations.ensure_current(state_dir)
    preserved = json.loads((state_dir / "wireguard.json").read_text(encoding="utf-8"))
    check("migration v21 preserves v2 multi-interface state", version == migrations.CURRENT_SCHEMA and preserved == existing)

# ----------------------------------------------------------------- templates
template = (repo / "webgui" / "app" / "templates" / "wireguard.html").read_text(encoding="utf-8")
peer_t = (repo / "webgui" / "app" / "templates" / "wireguard_peer.html").read_text(encoding="utf-8")
app_js = (repo / "webgui" / "app" / "static" / "app.js").read_text(encoding="utf-8")
for endpoint in (
    'action="/wireguard/interface/add"',
    'action="/wireguard/interface/update"',
    'action="/wireguard/interface/delete"',
    'action="/wireguard/interface/toggle"',
    'action="/wireguard/add"',
    'action="/wireguard/delete"',
):
    check(f"WireGuard template contains {endpoint}", endpoint in template)
check(
    "WireGuard form: interface select, split fields + DNS, JS toggle",
    'name="interface"' in template and 'name="full_tunnel"' in template
    and 'name="allowed_ips"' in template and 'name="dns"' in template
    and "data-wg-peer-form" in template and "data-wg-full" in template and "data-wg-split" in template
    and "data-wg-peer-form" in app_js,
)
check(
    "WireGuard peer page shows interface, AllowedIPs and DNS",
    "peer_interface" in peer_t and "peer_allowed" in peer_t and "peer_dns" in peer_t,
)
check(
    "WireGuard templates balanced",
    template.count("<div") == template.count("</div>")
    and template.count("<form") == template.count("</form>")
    and template.count("<section") == template.count("</section>")
    and peer_t.count("<div") == peer_t.count("</div>"),
)

print()
if failures:
    print(f"FAILURES ({len(failures)}): " + "; ".join(failures))
    raise SystemExit(1)
print("All Phase 21 unit tests passed.")
