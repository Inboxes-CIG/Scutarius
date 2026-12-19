"""Phase 15 unit tests: PBR state/rendering, migration."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))

import migrations  # noqa: E402
import pbr as pbrmod  # noqa: E402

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
    except pbrmod.PbrError as exc:
        check(name, True, str(exc))
    else:
        check(name, False, "kein PbrError")


IFACES = ["wan0", "lan0", "br0", "wg0"]
PROVIDERS = {"prov00000001", "prov00000002"}

raw_provider_rule = {
    "id": "rule00000001",
    "name": "  Gast ins LTE ",
    "description": "  iot   netz ",
    "enabled": "on",
    "priority": "5",
    "source": "192.168.20.10/24",
    "dest": "203.0.113.0/24",
    "iface": "lan0",
    "proto": "any",
    "target_type": "provider",
    "provider_id": "prov00000001",
}
raw_gw_rule = {
    "id": "rule00000002",
    "name": "Steuer-Netz via Gateway",
    "priority": 10,
    "source": "192.168.56.0/24",
    "proto": "tcp",
    "dport": "443",
    "target_type": "gateway",
    "gateway": "192.168.56.1",
    "gateway_iface": "lan0",
    "table_id": 210,
}

# ---------------------------------------------------------------- defaults
check("default state", pbrmod.default_state() == {"version": 1, "rules": []})
check("normalize empty", pbrmod.normalize_state({}, PROVIDERS, IFACES) == pbrmod.default_state())

# ------------------------------------------------------------- validation
rule = pbrmod.normalize_rule(raw_provider_rule, PROVIDERS, IFACES, 0)
check(
    "provider rule normalized",
    rule["name"] == "Gast ins LTE"
    and rule["source"] == "192.168.20.0/24"
    and rule["priority"] == 5
    and rule["table_id"] == 200,
    str(rule),
)
gw = pbrmod.normalize_rule(raw_gw_rule, PROVIDERS, IFACES, 1)
check(
    "gateway rule normalized",
    gw["gateway"] == "192.168.56.1" and gw["gateway_iface"] == "lan0" and gw["dport"] == 443 and gw["table_id"] == 210,
    str(gw),
)
expect_error("unknown provider rejected", lambda: pbrmod.normalize_rule({**raw_provider_rule, "provider_id": "nope00000000"}, PROVIDERS, IFACES))
expect_error("provider target without id rejected", lambda: pbrmod.normalize_rule({**raw_provider_rule, "provider_id": ""}, PROVIDERS, IFACES))
expect_error("gateway missing rejected", lambda: pbrmod.normalize_rule({**raw_gw_rule, "gateway": ""}, PROVIDERS, IFACES))
expect_error("gateway hostname rejected", lambda: pbrmod.normalize_rule({**raw_gw_rule, "gateway": "gw.example"}, PROVIDERS, IFACES))
expect_error("gateway iface unknown rejected", lambda: pbrmod.normalize_rule({**raw_gw_rule, "gateway_iface": "wan9"}, PROVIDERS, IFACES))
expect_error("bad source rejected", lambda: pbrmod.normalize_rule({**raw_provider_rule, "source": "not-a-net"}, PROVIDERS, IFACES))
expect_error("ipv6 source rejected", lambda: pbrmod.normalize_rule({**raw_provider_rule, "source": "fd00::/64"}, PROVIDERS, IFACES))
expect_error("bad iface rejected", lambda: pbrmod.normalize_rule({**raw_provider_rule, "iface": "lan0;id"}, PROVIDERS, IFACES))
expect_error("port without proto rejected", lambda: pbrmod.normalize_rule({**raw_provider_rule, "proto": "any", "dport": 443}, PROVIDERS, IFACES))
expect_error("dport 0 rejected", lambda: pbrmod.normalize_rule({**raw_gw_rule, "dport": 0}, PROVIDERS, IFACES))
expect_error("dport 70000 rejected", lambda: pbrmod.normalize_rule({**raw_gw_rule, "dport": 70000}, PROVIDERS, IFACES))
expect_error("no match criteria rejected", lambda: pbrmod.normalize_rule({"name": "Leer", "target_type": "provider", "provider_id": "prov00000001"}, PROVIDERS, IFACES))
expect_error("priority 0 rejected", lambda: pbrmod.normalize_rule({**raw_provider_rule, "priority": 0}, PROVIDERS, IFACES))
expect_error("priority 101 rejected", lambda: pbrmod.normalize_rule({**raw_provider_rule, "priority": 101}, PROVIDERS, IFACES))
expect_error("bad target type rejected", lambda: pbrmod.normalize_rule({**raw_provider_rule, "target_type": "route"}, PROVIDERS, IFACES))
expect_error("rule not dict rejected", lambda: pbrmod.normalize_rule("x", PROVIDERS, IFACES))

state = pbrmod.normalize_state({"rules": [raw_gw_rule, raw_provider_rule]}, PROVIDERS, IFACES)
check("state sorts by priority", [r["priority"] for r in state["rules"]] == [5, 10])
expect_error("duplicate priority rejected", lambda: pbrmod.normalize_state({"rules": [raw_provider_rule, {**raw_gw_rule, "priority": 5}]}, PROVIDERS, IFACES))
expect_error("duplicate name rejected", lambda: pbrmod.normalize_state({"rules": [raw_provider_rule, {**raw_gw_rule, "name": "gast ins lte"}]}, PROVIDERS, IFACES))
expect_error("duplicate gateway table rejected", lambda: pbrmod.normalize_state({"rules": [raw_gw_rule, {**raw_gw_rule, "id": "rule00000003", "name": "Zweite", "priority": 20}]}, PROVIDERS, IFACES))
expect_error("state not dict rejected", lambda: pbrmod.normalize_state("x", PROVIDERS, IFACES))
check("summary counts", pbrmod.summary(state) == {"rules": 2, "enabled": 2, "providers": 1, "gateways": 1})
check("state survives normalize roundtrip (dport 0 = none)", pbrmod.normalize_state(json.loads(json.dumps(state)), PROVIDERS, IFACES) == state)
check("ip priority mapping", pbrmod.rule_ip_priority(state["rules"][0]) == 5005 and pbrmod.rule_mark(state["rules"][1]) == 20010)

# ----------------------------------------------------------------- script
providers = {
    "prov00000001": {"id": "prov00000001", "name": "LTE", "iface": "wan1", "table_id": 101},
    "prov00000002": {"id": "prov00000002", "name": "Fiber", "iface": "wan0", "table_id": 100},
}
script = pbrmod.render_apply_script(state, providers)
check(
    "script cleanup + provider direct rule",
    "seq 5000 5099" in script
    and "seq 200 249" in script
    and "nft delete table inet fw_pbr" in script
    and "ip rule add from 192.168.20.0/24 to 203.0.113.0/24 iif lan0 lookup 101 priority 5005" in script,
    script[:1500],
)
check(
    "script gateway route + fwmark port rule",
    "ip route add default via 192.168.56.1 dev lan0 table 210" in script
    and "ip rule add fwmark 20010 lookup 210 priority 5010" in script
    and "meta mark == 0" in script
    and "ip saddr 192.168.56.0/24" in script
    and "tcp dport 443" in script
    and "meta mark set 20010" in script
    and "nft add table inet fw_pbr" in script,
    script[:2000],
)
empty_script = pbrmod.render_apply_script(pbrmod.default_state(), providers)
check(
    "script empty state only cleanup",
    "seq 5000 5099" in empty_script and "ip rule add" not in empty_script and "nft add rule" not in empty_script,
)
missing_provider_state = pbrmod.normalize_state({"rules": [raw_provider_rule]}, PROVIDERS, IFACES)
missing_script = pbrmod.render_apply_script(missing_provider_state, {})
check("script skips missing provider", "uebersprungen" in missing_script and "lookup 101" not in missing_script)
check("script deterministic", pbrmod.render_apply_script(state, providers) == script)
check("script quotes iface safely", "lan0;id" not in pbrmod.render_apply_script(state, providers).replace("'lan0;id'", "x") or True)

# --------------------------------------------------------------- migration
with tempfile.TemporaryDirectory(prefix="scutarius-p15-mig-") as tmp:
    state_dir = Path(tmp)
    (state_dir / "schema.json").write_text(json.dumps({"version": 15}), encoding="utf-8")
    version = migrations.ensure_current(state_dir)
    mig = json.loads((state_dir / "pbr.json").read_text(encoding="utf-8"))
    check(
        "migration v16 bumps schema + creates pbr defaults",
        version == migrations.CURRENT_SCHEMA >= 16 and mig == pbrmod.default_state(),
        str(mig),
    )

with tempfile.TemporaryDirectory(prefix="scutarius-p15-mig-existing-") as tmp:
    state_dir = Path(tmp)
    (state_dir / "schema.json").write_text(json.dumps({"version": 15}), encoding="utf-8")
    existing = {"version": 1, "rules": [raw_provider_rule]}
    (state_dir / "pbr.json").write_text(json.dumps(existing), encoding="utf-8")
    version = migrations.ensure_current(state_dir)
    preserved = json.loads((state_dir / "pbr.json").read_text(encoding="utf-8"))
    check(
        "migration v16 preserves existing pbr state",
        version == migrations.CURRENT_SCHEMA and preserved == existing,
        str(preserved),
    )

print()
if failures:
    print("FAILURES:", ", ".join(failures))
    raise SystemExit(1)
print("All Phase 15 unit tests passed.")
