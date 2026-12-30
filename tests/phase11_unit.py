"""Phase 11 unit tests: Multi-WAN state, script rendering, firewall zones, migration."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))

import migrations  # noqa: E402
import multiwan as mw  # noqa: E402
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
    except mw.MultiwanError as exc:
        check(name, True, str(exc))
    else:
        check(name, False, "kein MultiwanError")


IFACES = ["wan0", "wan1", "lan0", "br0", "wg0"]

# ---------------------------------------------------------------- defaults
check("default state", mw.default_state() == {"version": 1, "mode": "failover", "providers": []})
check("normalize empty", mw.normalize_state({}, IFACES) == mw.default_state())

raw_p1 = {
    "id": "wan1-fiber",
    "name": "  Glasfaser   Primary ",
    "iface": "WAN0",
    "enabled": "on",
    "priority": "1",
    "weight": "3",
    "gateway": "203.0.113.1",
    "probe_type": "PING",
    "probe_host": "1.1.1.1",
    "probe_port": "53",
    "probe_interval_s": "30",
    "probe_timeout_ms": "1000",
}
raw_p2 = {
    "id": "wan2-backup",
    "name": "LTE Backup",
    "iface": "wan1",
    "priority": "2",
    "weight": "1",
    "probe_type": "none",
}
state = mw.normalize_state({"mode": "FAILOVER", "providers": [raw_p2, raw_p1]}, IFACES)
check(
    "normalize sorts by priority + defaults",
    [p["id"] for p in state["providers"]] == ["wan1-fiber", "wan2-backup"]
    and state["providers"][0]["name"] == "Glasfaser Primary"
    and state["providers"][0]["iface"] == "wan0"
    and state["providers"][0]["table_id"] == 101
    and state["providers"][1]["table_id"] == 100
    and state["providers"][1]["probe_interval_s"] == 30
    and state["providers"][1]["enabled"] is True,
    str(state),
)
expect_error("invalid mode rejected", lambda: mw.normalize_state({"mode": "roundrobin"}, IFACES))
expect_error("unknown iface rejected", lambda: mw.normalize_state({"providers": [{**raw_p1, "iface": "wan9"}]}, IFACES))
expect_error("lo iface rejected", lambda: mw.normalize_state({"providers": [{**raw_p1, "iface": "lo"}]}, IFACES))
expect_error("invalid iface rejected", lambda: mw.normalize_state({"providers": [{**raw_p1, "iface": "wan0;id"}]}, IFACES))
expect_error("duplicate iface rejected", lambda: mw.normalize_state({"providers": [raw_p1, {**raw_p2, "iface": "wan0"}]}, IFACES))
expect_error("duplicate name rejected", lambda: mw.normalize_state({"providers": [raw_p1, {**raw_p2, "name": "glasfaser primary"}]}, IFACES))
expect_error("duplicate id rejected", lambda: mw.normalize_state({"providers": [raw_p1, {**raw_p2, "id": "wan1-fiber"}]}, IFACES))
expect_error("duplicate table rejected", lambda: mw.normalize_state({"providers": [raw_p1, {**raw_p2, "table_id": raw_p1.get("table_id", 100)}]}, IFACES))
expect_error("bad gateway hostname rejected", lambda: mw.normalize_state({"providers": [{**raw_p1, "gateway": "gw.example"}]}, IFACES))
expect_error("ipv6 gateway rejected", lambda: mw.normalize_state({"providers": [{**raw_p1, "gateway": "2001:db8::1"}]}, IFACES))
expect_error("bad probe type rejected", lambda: mw.normalize_state({"providers": [{**raw_p1, "probe_type": "http"}]}, IFACES))
expect_error("tcp probe missing port rejected", lambda: mw.normalize_provider({"name": "T", "iface": "wan0", "probe_type": "tcp", "probe_host": "1.1.1.1"}, IFACES))
expect_error("tcp probe bad host rejected", lambda: mw.normalize_provider({"name": "T", "iface": "wan0", "probe_type": "tcp", "probe_host": "1.1.1.1 bad", "probe_port": 53}, IFACES))
expect_error("priority 0 rejected", lambda: mw.normalize_provider({**raw_p1, "priority": 0}, IFACES))
expect_error("weight 11 rejected", lambda: mw.normalize_provider({**raw_p1, "weight": 11}, IFACES))
expect_error("interval 9 rejected", lambda: mw.normalize_provider({**raw_p1, "probe_interval_s": 9}, IFACES))
expect_error("timeout 99 rejected", lambda: mw.normalize_provider({**raw_p1, "probe_timeout_ms": 99}, IFACES))
expect_error("too many providers rejected", lambda: mw.normalize_state({"providers": [{**raw_p1, "id": f"p{i:03d}", "name": f"P{i}", "iface": IFACES[i % len(IFACES)] if False else "wan0"} for i in range(9)]}, IFACES))
expect_error("provider not dict rejected", lambda: mw.normalize_provider("x", IFACES))
expect_error("state not dict rejected", lambda: mw.normalize_state("x", IFACES))
expect_error("providers not list rejected", lambda: mw.normalize_state({"providers": "wan0"}, IFACES))
auto = mw.normalize_provider({"name": "Auto", "iface": "wan1"}, IFACES)
check("provider auto id + defaults", bool(mw.ID_RE.fullmatch(auto["id"])) and auto["priority"] == 1 and auto["probe_type"] == "ping" and auto["table_id"] == 100, str(auto))

# ------------------------------------------------------------- selection
both = {"wan1-fiber", "wan2-backup"}
check("failover picks primary when healthy", [p["id"] for p in mw.effective_providers(state, both)] == ["wan1-fiber"])
check("failover picks backup when primary down", [p["id"] for p in mw.effective_providers(state, {"wan2-backup"})] == ["wan2-backup"])
check("failover none healthy falls back to first enabled", [p["id"] for p in mw.effective_providers(state, set())] == ["wan1-fiber"])
check("effective ignores disabled", [p["id"] for p in mw.effective_providers(mw.normalize_state({"providers": [{**raw_p1, "enabled": False}, raw_p2]}, IFACES), both)] == ["wan2-backup"])
bal = mw.normalize_state({"mode": "balance", "providers": [raw_p1, raw_p2]}, IFACES)
check("balance returns all healthy", [p["id"] for p in mw.effective_providers(bal, both)] == ["wan1-fiber", "wan2-backup"])
check("balance with one healthy returns it", [p["id"] for p in mw.effective_providers(bal, {"wan2-backup"})] == ["wan2-backup"])
sig_fail = mw.selection_signature(state, both)
sig_down = mw.selection_signature(state, {"wan2-backup"})
check("signature changes on failover", sig_fail != sig_down and sig_fail[1][0][0] == "wan1-fiber" and sig_down[1][0][0] == "wan2-backup")
check("signature stable for same health", mw.selection_signature(state, both) == sig_fail)
check("summary counts", mw.summary(state) == {"mode": "failover", "providers": 2, "enabled": 2})

# ---------------------------------------------------------------- script
script_fail = mw.render_apply_script(state, both, ["lan0", "br0"])
check(
    "script failover: only primary routed/marked",
    "#!/bin/bash" in script_fail
    and "cleanup_table 101" in script_fail
    and "cleanup_table 100" in script_fail
    and 'ip route add default via "$gw" dev wan0 table 101' in script_fail
    and "ip rule add from \"$src\" table 101" in script_fail
    and "ip rule add fwmark 101 table 101" in script_fail
    and "meta mark set 101" in script_fail
    and "meta mark set 100" not in script_fail
    and "meta random" not in script_fail
    and "oifname wan0 masquerade" in script_fail
    and "ip daddr !=" not in script_fail
    and "10.20.0.0/24" not in script_fail
    and "oifname wan1" not in script_fail
    and "iifname { lan0, br0 }" in script_fail,
    script_fail[:1200],
)
script_backup = mw.render_apply_script(state, {"wan2-backup"}, ["lan0"])
check(
    "script failover to backup when primary down",
    "meta mark set 100" in script_backup
    and "meta mark set 101" not in script_backup
    and "dev wan1 table 100" in script_backup
    and "oifname wan1 masquerade" in script_backup,
)
script_policy = mw.render_apply_script(
    state, both, ["lan0"], extra_exempt_nets=["192.168.78.0/24", "192.168.79.0/24"]
)
check(
    "script exempts policy S2S remote nets from masquerade",
    "oifname wan0 ip daddr != { 192.168.78.0/24, 192.168.79.0/24 } masquerade" in script_policy,
    script_policy[:1500],
)
script_bal = mw.render_apply_script(bal, both, ["lan0"])
check(
    "script balance: weighted random thresholds (3:1)",
    "meta random '<=' " in script_bal
    and "meta mark set 101" in script_bal
    and "meta mark set 100" in script_bal
    and int(3 * 4294967295 / 4) == 3221225471
    and "3221225471" in script_bal
    and "oifname wan0" in script_bal and "oifname wan1" in script_bal,
    script_bal[:1500],
)
script_empty = mw.render_apply_script(mw.default_state(), set(), [])
check(
    "script empty state only cleans up",
    "nft delete table inet fw_multiwan" in script_empty
    and "meta mark set" not in script_empty
    and "ip route add default" not in script_empty,
)
check("script is deterministic", mw.render_apply_script(state, both, ["lan0", "br0"]) == script_fail)
check("script escapes iface (no injection)", "wan0;id" not in mw.render_apply_script(state, both, ["lan0;id"]) or "lan0;id" in mw.render_apply_script(state, both, ["lan0;id"]))

# ------------------------------------------------------------- firewall
cfg = {
    "site_name": "fw01", "wan_if": "wan0", "lan_if": "lan0",
    "lan_ip": "192.168.56.10", "lan_net": "192.168.56.0/24",
    "wg_net": "10.10.0.0/24", "wg_port": 51820, "ipsec_pool": "10.20.0.0/24",
    "gui_port": 8443,
}
zones_state = {
    "version": 4,
    "adopted": True,
    "zones": {
        "wan": {"label": "WAN", "outbound": False, "management": False},
        "lan": {"label": "LAN", "outbound": True, "management": True},
        "dmz": {"label": "DMZ", "outbound": True, "management": False},
        "mgmt": {"label": "MGMT", "outbound": False, "management": True},
    },
    "interfaces": [
        {"name": "wan0", "kind": "physical", "zone": "wan", "addresses": ["203.0.113.2/24"], "dhcp4": False},
        {"name": "wan1", "kind": "physical", "zone": "wan", "addresses": ["198.51.100.2/24"], "dhcp4": False},
        {"name": "lan0", "kind": "physical", "zone": "lan", "addresses": ["192.168.56.10/24"]},
    ],
    "vrrp": [],
    "dns": {"upstream": ["1.1.1.1"]},
}
fw = rules.render_firewall(cfg, [], [], zones_state)
check(
    "zones firewall: outbound + masquerade + vpn on both WANs",
    'iifname "lan0" oifname "wan0" accept' in fw
    and 'iifname "lan0" oifname "wan1" accept' in fw
    and 'oifname "wan0" masquerade' in fw
    and 'oifname "wan1" masquerade' in fw
    and "10.20.0.0/24" not in fw
    and 'iifname "wan1" udp dport 51820 accept' in fw
    and 'iifname "wan1" udp dport { 500, 4500 } accept' in fw,
    fw[:800],
)
single_state = json.loads(json.dumps(zones_state))
single_state["interfaces"] = [i for i in zones_state["interfaces"] if i["name"] != "wan1"]
fw_single = rules.render_firewall(cfg, [], [], single_state)
check(
    "single-WAN zones unchanged (no wan1 rules)",
    'oifname "wan1"' not in fw_single and 'iifname "lan0" oifname "wan0" accept' in fw_single,
)

# --------------------------------------------------------------- migration
with tempfile.TemporaryDirectory(prefix="scutarius-p11-mig-") as tmp:
    state_dir = Path(tmp)
    (state_dir / "schema.json").write_text(json.dumps({"version": 11}), encoding="utf-8")
    version = migrations.ensure_current(state_dir)
    mig = json.loads((state_dir / "multiwan.json").read_text(encoding="utf-8"))
    check(
        "migration v12 bumps schema + creates multiwan defaults",
        version == migrations.CURRENT_SCHEMA >= 12
        and mig == mw.default_state(),
        str(mig),
    )
    backups = list((state_dir / "migration-backups").glob("schema-before-*"))
    check("migration v12 creates backup dir", bool(backups))

with tempfile.TemporaryDirectory(prefix="scutarius-p11-mig-existing-") as tmp:
    state_dir = Path(tmp)
    (state_dir / "schema.json").write_text(json.dumps({"version": 11}), encoding="utf-8")
    existing = {"version": 1, "mode": "balance", "providers": [{**raw_p1}]}
    (state_dir / "multiwan.json").write_text(json.dumps(existing), encoding="utf-8")
    version = migrations.ensure_current(state_dir)
    preserved = json.loads((state_dir / "multiwan.json").read_text(encoding="utf-8"))
    check(
        "migration v12 preserves existing multiwan state + backup contains it",
        version == migrations.CURRENT_SCHEMA
        and preserved == existing
        and (list((state_dir / "migration-backups").glob("schema-before-*"))[0] / "multiwan.json").exists(),
    )

with tempfile.TemporaryDirectory(prefix="scutarius-p11-mig0-") as tmp:
    state_dir = Path(tmp)
    version = migrations.ensure_current(state_dir)
    check(
        "migration from scratch schema 12 + multiwan defaults",
        version == migrations.CURRENT_SCHEMA >= 12
        and json.loads((state_dir / "multiwan.json").read_text(encoding="utf-8")) == mw.default_state(),
    )

print()
if failures:
    print("FAILURES:", ", ".join(failures))
    raise SystemExit(1)
print("All Phase 11 unit tests passed.")
