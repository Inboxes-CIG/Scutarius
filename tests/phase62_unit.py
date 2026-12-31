"""Phase 62 unit tests: own default firewall rule descriptions, migration v26."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, APP / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def main() -> int:
    rules = load("rules")
    migrations = load("migrations")
    blocklog = load("blocklog")
    config = load("config")

    defaults = rules.default_filter_rules(["ens18"])
    descs = [rule["desc"] for rule in defaults]
    check(
        "default rules keep stable ids, count and explicit families",
        len(defaults) == 19
        and [r["id"] for r in defaults][0] == "defconf-input-invalid"
        and [r["id"] for r in defaults][-1] == "defconf-forward-wan-drop-v6"
        and all(r.get("family") in ("ipv4", "ipv6") for r in defaults)
        and len({r["family"] for r in defaults}) == 2,
        str([r["id"] for r in defaults]),
    )
    check(
        "default rule descriptions use own wording without defconf prefix or MikroTik references",
        all(desc and "defconf:" not in desc.lower() and "mikrotik" not in desc.lower() for desc in descs)
        and all(not desc.lower().startswith("defconf") for desc in descs)
        and "Drop invalid input connection state" in descs
        and "Allow established and related input" in descs
        and "Block WAN traffic unless explicitly allowed" in descs
        and "Allow HIP protocol 139" not in descs,
        str(descs),
    )
    check(
        "description helper resolves static and WAN-specific ids",
        rules.default_rule_description("defconf-input-icmpv6")
        == "Allow ICMPv6 discovery and diagnostics"
        and rules.default_rule_description("defconf-input-invalid-v6")
        == "Drop invalid input connection state"
        and rules.default_rule_description("defconf-forward-wan-drop")
        == "Block WAN traffic unless explicitly allowed"
        and rules.default_rule_description("defconf-forward-wan-drop-ens18")
        == "Block WAN traffic unless explicitly allowed"
        and rules.default_rule_description("unknown") == "",
    )

    cfg = {
        "wan_if": "ens18",
        "lan_if": "ens19",
        "gui_port": 8443,
        "ipsec_pool": "10.20.0.0/24",
        "ipsec_configured": False,
    }
    state = {
        "adopted": True,
        "zones": {
            "wan": {"outbound": False, "management": False},
            "lan": {"outbound": True, "management": True},
        },
        "interfaces": [
            {"name": "ens18", "kind": "physical", "zone": "wan", "addresses": ["203.0.113.2/24"],
             "dhcp4": False, "dhcp_server": {"enabled": False}, "dns": {"enabled": False}},
            {"name": "ens19", "kind": "physical", "zone": "lan", "addresses": ["192.168.56.1/24"],
             "dhcp4": False, "dhcp_server": {"enabled": False}, "dns": {"enabled": False}},
        ],
        "management": {"interface": "ens19", "ip": "192.168.56.1"},
    }
    text = rules.render_firewall(cfg, [], [], state=state, filter_rules=copy.deepcopy(defaults))
    check(
        "rendered firewall comments use new descriptions and no defconf: text",
        "defconf:" not in text
        and 'comment "Drop invalid input connection state"' in text
        and 'comment "Allow established and related input"' in text
        and 'comment "Allow ICMPv6 forwarding"' in text
        and 'comment "Block WAN traffic unless explicitly allowed"' in text
        and "# default rule: drop WAN traffic not explicitly accepted/DSTNATed" in text,
    )
    check(
        "block-log reason label still understands existing default rule log tokens",
        blocklog.reason_label("default-defconf-forward-wan-drop-ens18")
        == "Standardregel: WAN-Forward ohne DNAT/Erlaubnis"
        and blocklog.reason_label("default-defconf-forward-bad-ipv6-src")
        == "Standardregel: ungueltige IPv6-Quelle",
    )

    old_rules = [
        {
            "id": "defconf-input-invalid",
            "chain": "input",
            "action": "drop",
            "proto": "any",
            "ct_state": ["invalid"],
            "desc": "defconf: drop invalid",
            "default": True,
            "enabled": True,
            "hook": "input_pre",
            "stage": "pre",
        },
        {
            "id": "defconf-input-icmp",
            "chain": "input",
            "action": "accept",
            "proto": "icmp",
            "desc": "Eigene Anpassung",
            "default": True,
            "enabled": True,
            "hook": "input_post",
            "stage": "post",
        },
        {
            "id": "defconf-forward-wan-drop-ens18",
            "chain": "forward",
            "action": "drop",
            "proto": "any",
            "iif": "ens18",
            "desc": "defconf: drop WAN traffic not DSTNATed",
            "default": True,
            "enabled": True,
            "hook": "forward_wan_drop",
            "stage": "post",
        },
        {
            "id": "user-1",
            "chain": "input",
            "action": "accept",
            "proto": "tcp",
            "dport": "22",
            "desc": "defconf: keep custom user text",
            "default": False,
            "enabled": True,
        },
    ]
    refreshed, changed = rules.refresh_default_rule_descriptions(copy.deepcopy(old_rules))
    by_id = {r["id"]: r for r in refreshed}
    check(
        "refresh updates old built-in descriptions only and preserves custom/user text",
        changed == 2
        and by_id["defconf-input-invalid"]["desc"]
        == "Drop invalid input connection state"
        and by_id["defconf-forward-wan-drop-ens18"]["desc"]
        == "Block WAN traffic unless explicitly allowed"
        and by_id["defconf-input-icmp"]["desc"] == "Eigene Anpassung"
        and by_id["user-1"]["desc"] == "defconf: keep custom user text"
        and by_id["defconf-input-invalid"]["hook"] == "input_pre"
        and by_id["defconf-forward-wan-drop-ens18"]["iif"] == "ens18",
        str(refreshed),
    )
    refreshed_again, changed_again = rules.refresh_default_rule_descriptions(refreshed)
    check("refresh is idempotent", changed_again == 0 and refreshed_again == refreshed)

    with tempfile.TemporaryDirectory(prefix="scutarius-p62-mig-") as tmp:
        state_dir = Path(tmp)
        (state_dir / "schema.json").write_text(json.dumps({"version": 25}), encoding="utf-8")
        (state_dir / "filter-rules.json").write_text(json.dumps(old_rules), encoding="utf-8")
        version = migrations.ensure_current(state_dir)
        migrated = json.loads((state_dir / "filter-rules.json").read_text(encoding="utf-8"))
        m_by_id = {r["id"]: r for r in migrated}
        backups = list((state_dir / "migration-backups").glob("schema-before-*"))
        check(
            "migration v26/v27 refreshes descriptions, splits families and migrates WAN zone defaults",
            version == migrations.CURRENT_SCHEMA == 29
            and m_by_id["defconf-input-invalid"]["desc"]
            == "Drop invalid input connection state"
            and m_by_id["defconf-input-invalid"]["family"] == "ipv4"
            and m_by_id["defconf-input-invalid-v6"]["family"] == "ipv6"
            and m_by_id["defconf-forward-wan-drop"]["desc"]
            == "Block WAN traffic unless explicitly allowed"
            and m_by_id["defconf-forward-wan-drop"]["source_zone"] == "wan"
            and m_by_id["defconf-forward-wan-drop"]["iif"] == ""
            and m_by_id["defconf-forward-wan-drop-v6"]["family"] == "ipv6"
            and "defconf-forward-wan-drop-ens18" not in m_by_id
            and "defconf-forward-wan-drop-ens18-v6" not in m_by_id
            and m_by_id["defconf-input-icmp"]["desc"] == "Eigene Anpassung"
            and m_by_id["user-1"]["desc"] == "defconf: keep custom user text"
            and m_by_id["user-1"]["family"] == "ipv4"
            and bool(backups),
            str(migrated),
        )
        migrations.ensure_current(state_dir)
        migrated2 = json.loads((state_dir / "filter-rules.json").read_text(encoding="utf-8"))
        check("migration v26/v27 is idempotent", migrated2 == migrated)

    with tempfile.TemporaryDirectory(prefix="scutarius-p62-fresh-") as tmp:
        state_dir = Path(tmp)
        (state_dir / "schema.json").write_text(json.dumps({"version": 24}), encoding="utf-8")
        (state_dir / "config.json").write_text(json.dumps({"wan_if": "ens18"}), encoding="utf-8")
        (state_dir / "interfaces.json").write_text(
            json.dumps({"adopted": True, "interfaces": [{"name": "ens18", "zone": "wan"}]}),
            encoding="utf-8",
        )
        version = migrations.ensure_current(state_dir)
        seeded = json.loads((state_dir / "filter-rules.json").read_text(encoding="utf-8"))
        check(
            "fresh migration seeds family-specific defaults with new descriptions",
            version == 29
            and len(seeded) == 19
            and all("defconf:" not in str(r.get("desc", "")) for r in seeded)
            and all(r.get("family") in ("ipv4", "ipv6") for r in seeded)
            and all(
                r.get("source_zone") == "wan"
                for r in seeded
                if r["id"] in (
                    "defconf-forward-invalid",
                    "defconf-forward-established",
                    "defconf-forward-wan-drop",
                    "defconf-forward-wan-drop-v6",
                )
            ),
            str(seeded)[:500],
        )

    check("product version is 0.8.53", config.PRODUCT_VERSION == "0.8.53", config.PRODUCT_VERSION)
    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 62 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
