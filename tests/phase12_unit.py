"""Phase 12 unit tests: IPv6 server state, radvd/Kea rendering, firewall, migration."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))

import interfaces as ifaces  # noqa: E402
import migrations  # noqa: E402
import rules  # noqa: E402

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
    except ifaces.InterfaceError as exc:
        check(name, True, str(exc))
    else:
        check(name, False, "kein InterfaceError")


ZONES = {
    "wan": {"label": "WAN", "outbound": False, "management": False, "fixed": True},
    "lan": {"label": "LAN", "outbound": True, "management": True, "fixed": True},
    "dmz": {"label": "DMZ", "outbound": True, "management": False, "fixed": True},
    "mgmt": {"label": "MGMT", "outbound": False, "management": True, "fixed": True},
}
INVENTORY = [
    {"name": "wan0", "mac": "08:00:27:aa:00:01", "kind": "physical"},
    {"name": "lan0", "mac": "08:00:27:aa:00:02", "kind": "physical"},
    {"name": "br0", "mac": "08:00:27:aa:00:03", "kind": "bridge"},
]


def make_iface(name="br0", kind="bridge", zone="dmz", v6="fd00:88::1/64", server=None, dns_enabled=True):
    item = {
        "name": name,
        "kind": kind,
        "zone": zone,
        "addresses": [v6] if v6 else [],
        "dhcp_server": {"enabled": False},
        "dns": {"enabled": dns_enabled},
        "ipv6_server": server if server is not None else ifaces.default_ipv6_server(),
    }
    if kind == "bridge":
        item["members"] = ["lan0"]
        item["stp_mode"] = "none"
    if kind == "physical":
        item["mac"] = INVENTORY[1]["mac"] if name == "lan0" else INVENTORY[0]["mac"]
    return item


def make_state(items):
    return {
        "version": ifaces.STATE_VERSION,
        "adopted": True,
        "zones": ZONES,
        "interfaces": items,
        "vrrp": [],
        "dhcp_static": [],
        "dns_static": [],
        "dns": {"upstream": ["1.1.1.1"]},
        "management": {"interface": "lan0", "ip": "192.168.56.10"},
    }


def norm(items):
    return ifaces.normalize_state(make_state(items), INVENTORY, strict=False)


# ---------------------------------------------------------------- defaults
check("STATE_VERSION is 5", ifaces.STATE_VERSION == 5)
check(
    "default ipv6_server exact",
    ifaces.default_ipv6_server()
    == {
        "enabled": False,
        "mode": "slaac",
        "dns_servers": [],
        "lease_time_s": 3600,
        "ra_interval_s": 30,
        "router_lifetime_s": 1800,
        "pool_start": "",
        "pool_end": "",
        "ndp_proxy": False,
        "ndp_upstream": "",
    },
)
state = norm([make_iface(name="lan0", kind="physical", zone="lan", v6="192.168.56.10/24")])
check(
    "normalize fills ipv6_server default when missing",
    state["interfaces"][0]["ipv6_server"] == ifaces.default_ipv6_server(),
    str(state["interfaces"][0].get("ipv6_server")),
)

# ------------------------------------------------------------- validation
slaac = {"enabled": True, "mode": "slaac", "dns_servers": ["fd00::1"], "lease_time_s": 7200, "ra_interval_s": 60, "router_lifetime_s": 900}
norm_slaac = norm([make_iface(server=slaac)])
srv = norm_slaac["interfaces"][0]["ipv6_server"]
check(
    "slaac server normalized (no pool needed)",
    srv["enabled"] is True and srv["mode"] == "slaac" and srv["dns_servers"] == ["fd00::1"]
    and srv["lease_time_s"] == 7200 and srv["pool_start"] == "" and srv["pool_end"] == "",
    str(srv),
)
expect_error("invalid mode rejected", lambda: norm([make_iface(server={**slaac, "mode": "dhcp"})]))
expect_error("server without static v6 rejected", lambda: norm([make_iface(v6="", server=slaac)]))
expect_error("server in WAN zone rejected", lambda: norm([make_iface(name="wan0", kind="physical", zone="wan", server=slaac)]))
expect_error("dns server not IP rejected", lambda: norm([make_iface(server={**slaac, "dns_servers": ["bad host"]})]))
expect_error("too many dns servers rejected", lambda: norm([make_iface(server={**slaac, "dns_servers": [f"fd00:{i}::1" for i in range(5)]})]))
expect_error("lease too small rejected", lambda: norm([make_iface(server={**slaac, "lease_time_s": 10})]))
expect_error("ra interval too small rejected", lambda: norm([make_iface(server={**slaac, "ra_interval_s": 3})]))
expect_error("router lifetime negative rejected", lambda: norm([make_iface(server={**slaac, "router_lifetime_s": -1})]))
expect_error("pool start without end rejected", lambda: norm([make_iface(server={**slaac, "mode": "dhcpv6-stateful", "pool_start": "fd00:88::64"})]))
expect_error("pool reversed rejected", lambda: norm([make_iface(server={**slaac, "mode": "dhcpv6-stateful", "pool_start": "fd00:88::c8", "pool_end": "fd00:88::64"})]))
expect_error("pool outside subnet rejected", lambda: norm([make_iface(server={**slaac, "mode": "dhcpv6-stateful", "pool_start": "fd00:99::64", "pool_end": "fd00:99::c8"})]))
expect_error("pool containing router rejected", lambda: norm([make_iface(server={**slaac, "mode": "dhcpv6-stateful", "pool_start": "fd00:88::1", "pool_end": "fd00:88::c8"})]))
expect_error("pool ipv4 rejected", lambda: norm([make_iface(server={**slaac, "mode": "dhcpv6-stateful", "pool_start": "192.168.56.100", "pool_end": "192.168.56.200"})]))
expect_error("tiny prefix stateful without pool rejected", lambda: norm([make_iface(v6="fd00:88::1/126", server={**slaac, "mode": "dhcpv6-stateful"})]))

stateful_auto = norm([make_iface(server={**slaac, "mode": "dhcpv6-stateful", "dns_servers": []})])
srv = stateful_auto["interfaces"][0]["ipv6_server"]
check(
    "stateful auto pool derived (.100-.200)",
    srv["pool_start"] == "fd00:88::64" and srv["pool_end"] == "fd00:88::c8",
    str(srv),
)
check(
    "effective dns falls back to router v6 when dns enabled",
    ifaces.effective_ipv6_dns_servers(stateful_auto["interfaces"][0]) == ["fd00:88::1"],
)
nodns = norm([make_iface(server={**slaac, "dns_servers": []}, dns_enabled=False)])
check("effective dns empty when dns disabled + none configured", ifaces.effective_ipv6_dns_servers(nodns["interfaces"][0]) == [])
explicit = norm([make_iface(server={**slaac, "dns_servers": ["2001:db8::53"]})])
check("effective dns uses configured", ifaces.effective_ipv6_dns_servers(explicit["interfaces"][0]) == ["2001:db8::53"])

# ------------------------------------------------------------------ radvd
text, count = ifaces.render_radvd(stateful_auto)
check(
    "radvd stateful: managed/other on, autonomous off, prefix+RDNSS+MTU",
    count == 1
    and "interface br0" in text
    and "AdvManagedFlag on;" in text
    and "AdvOtherConfigFlag on;" in text
    and "prefix fd00:88::/64" in text
    and "AdvAutonomous off;" in text
    and "RDNSS fd00:88::1" in text
    and "AdvLinkMTU 1500;" in text
    and "MaxRtrAdvInterval 60;" in text,
    text[:900],
)
text_slaac, _ = ifaces.render_radvd(norm_slaac)
check(
    "radvd slaac: autonomous on, managed/other off",
    "AdvAutonomous on;" in text_slaac and "AdvManagedFlag off;" in text_slaac and "AdvOtherConfigFlag off;" in text_slaac,
)
text_stateless, _ = ifaces.render_radvd(norm([make_iface(server={**slaac, "mode": "dhcpv6-stateless"})]))
check(
    "radvd stateless: other on, autonomous off",
    "AdvOtherConfigFlag on;" in text_stateless and "AdvAutonomous off;" in text_stateless and "AdvManagedFlag off;" in text_stateless,
)
text_both, _ = ifaces.render_radvd(norm([make_iface(server={**slaac, "mode": "slaac-dhcpv6"})]))
check(
    "radvd slaac-dhcpv6: managed+other+autonomous on",
    "AdvManagedFlag on;" in text_both and "AdvAutonomous on;" in text_both and "AdvOtherConfigFlag on;" in text_both,
)
text_none, count_none = ifaces.render_radvd(norm([make_iface()]))
check("radvd disabled: header only count 0", count_none == 0 and "no IPv6 server" in text_none and "interface br0" not in text_none)
check("radvd deterministic", ifaces.render_radvd(stateful_auto)[0] == text)

# -------------------------------------------------------------------- kea
kea_text, kea_count = ifaces.render_kea_dhcp6(stateful_auto)
kea = json.loads(kea_text)
subnet = kea["Dhcp6"]["subnet6"][0]
check(
    "kea stateful config structure",
    kea_count == 1
    and kea["Dhcp6"]["interfaces-config"]["interfaces"] == ["br0"]
    and subnet["subnet"] == "fd00:88::/64"
    and subnet["interface"] == "br0"
    and subnet["pools"] == [{"pool": "fd00:88::64 - fd00:88::c8"}]
    and subnet["valid-lifetime"] == 7200
    and subnet["option-data"] == [{"name": "dns-servers", "data": "fd00:88::1"}]
    and kea["Dhcp6"]["lease-database"]["name"] == "/var/lib/kea/kea-leases6.csv"
    and kea["Dhcp6"]["lease-database"]["type"] == "memfile",
    kea_text[:900],
)
kea_none, kea_none_count = ifaces.render_kea_dhcp6(norm_slaac)
check("kea slaac-only: no config count 0", kea_none_count == 0 and "no stateful" in kea_none)
kea_both, kea_both_count = ifaces.render_kea_dhcp6(norm([make_iface(server={**slaac, "mode": "slaac-dhcpv6"})]))
check("kea slaac-dhcpv6 included", kea_both_count == 1 and "fd00:88::/64" in kea_both)
check("kea deterministic", ifaces.render_kea_dhcp6(stateful_auto)[0] == kea_text)

# --------------------------------------------------------------- firewall
cfg = {
    "site_name": "fw01", "wan_if": "wan0", "lan_if": "lan0",
    "lan_ip": "192.168.56.10", "lan_net": "192.168.56.0/24",
    "wg_net": "10.10.0.0/24", "wg_port": 51820, "ipsec_pool": "10.20.0.0/24",
    "gui_port": 8443,
}
zones_state = {
    "adopted": True,
    "zones": ZONES,
    "interfaces": [
        {"name": "wan0", "kind": "physical", "zone": "wan", "addresses": ["203.0.113.2/24"], "dhcp4": False},
        {"name": "br0", "kind": "bridge", "zone": "dmz", "addresses": ["fd00:88::1/64"], "ipv6_server": {**slaac, "mode": "dhcpv6-stateful", "pool_start": "fd00:88::64", "pool_end": "fd00:88::c8"}},
    ],
    "vrrp": [],
    "dns": {"upstream": ["1.1.1.1"]},
}
fw = rules.render_firewall(cfg, [], [], zones_state)
check(
    "firewall: DHCPv6 UDP 547 accepted on server iface",
    'iifname "br0" udp dport 547 accept' in fw and "dport 547" in fw,
)
fw_off = rules.render_firewall(cfg, [], [], {**zones_state, "interfaces": [{**zones_state["interfaces"][1], "ipv6_server": ifaces.default_ipv6_server()}, zones_state["interfaces"][0]]})
check("firewall: no 547 rule when server disabled", "dport 547" not in fw_off)

# --------------------------------------------------------------- migration
with tempfile.TemporaryDirectory(prefix="scutarius-p12-mig-") as tmp:
    state_dir = Path(tmp)
    (state_dir / "schema.json").write_text(json.dumps({"version": 12}), encoding="utf-8")
    (state_dir / "interfaces.json").write_text(
        json.dumps({"version": 4, "interfaces": [{"name": "br0", "kind": "bridge", "zone": "dmz", "addresses": ["fd00:88::1/64"]}]}),
        encoding="utf-8",
    )
    version = migrations.ensure_current(state_dir)
    mig_schema = json.loads((state_dir / "schema.json").read_text(encoding="utf-8"))
    mig_ifaces = json.loads((state_dir / "interfaces.json").read_text(encoding="utf-8"))
    check(
        "migration v13 bumps schema + interfaces v5 with ipv6_server defaults",
        version == migrations.CURRENT_SCHEMA >= 13
        and mig_schema["version"] == migrations.CURRENT_SCHEMA
        and mig_ifaces["version"] == 5
        and mig_ifaces["interfaces"][0]["ipv6_server"] == ifaces.default_ipv6_server(),
        str(mig_ifaces),
    )
    backups = list((state_dir / "migration-backups").glob("schema-before-*"))
    check("migration v13 backup exists", bool(backups))

with tempfile.TemporaryDirectory(prefix="scutarius-p12-mig-existing-") as tmp:
    state_dir = Path(tmp)
    (state_dir / "schema.json").write_text(json.dumps({"version": 12}), encoding="utf-8")
    existing_server = {**slaac, "pool_start": "", "pool_end": ""}
    (state_dir / "interfaces.json").write_text(
        json.dumps({"version": 5, "interfaces": [{"name": "br0", "ipv6_server": existing_server}]}),
        encoding="utf-8",
    )
    version = migrations.ensure_current(state_dir)
    preserved = json.loads((state_dir / "interfaces.json").read_text(encoding="utf-8"))
    check(
        "migration v13 preserves existing ipv6_server config",
        version == migrations.CURRENT_SCHEMA and preserved["interfaces"][0]["ipv6_server"] == existing_server,
        str(preserved),
    )

print()
if failures:
    print("FAILURES:", ", ".join(failures))
    raise SystemExit(1)
print("All Phase 12 unit tests passed.")
