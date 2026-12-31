"""Phase 88 unit tests: default untracked accept rules removed (migration v28)."""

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

import rules  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {str(detail)[:1600]}")
        FAILURES.append(name)


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, APP / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def main() -> int:
    config = load("config")
    migrations = load("migrations")
    check("product version is 0.8.53", config.PRODUCT_VERSION == "0.8.53", config.PRODUCT_VERSION)

    # ----------------------------------------------------- default rules
    defaults = rules.default_filter_rules(["wan0"])
    ids = [r["id"] for r in defaults]
    check(
        "default rules no longer include accept-untracked input/forward rules",
        len(defaults) == 19
        and all(
            bad not in ids
            for bad in (
                "defconf-input-untracked",
                "defconf-input-untracked-v6",
                "defconf-forward-untracked",
                "defconf-forward-untracked-v6",
            )
        )
        and not any("untracked" in (r.get("ct_state") or []) for r in defaults)
        and "defconf-input-untracked" not in rules.DEFAULT_RULE_DESCRIPTIONS
        and "defconf-forward-untracked" not in rules.DEFAULT_RULE_DESCRIPTIONS,
        str(ids),
    )
    hooks = {hook: [r for r in defaults if r["hook"] == hook] for hook in rules.DEFAULT_RULE_HOOKS}
    check(
        "remaining default hook counts drop further after HIP removal",
        len(hooks["input_pre"]) == 2
        and len(hooks["input_post"]) == 7
        and len(hooks["forward_pre"]) == 5
        and len(hooks["forward_auth"]) == 3
        and len(hooks["forward_wan_drop"]) == 2,
        str({k: len(v) for k, v in hooks.items()}),
    )

    cfg = {
        "wan_if": "wan0",
        "lan_if": "lan0",
        "lan_net": "192.168.56.0/24",
        "wg_net": "10.10.0.0/24",
        "wg_port": 51820,
        "gui_port": 8443,
    }
    zone_state = {
        "adopted": True,
        "zones": {
            "wan": {"outbound": False, "management": False},
            "lan": {"outbound": True, "management": True},
        },
        "interfaces": [
            {"name": "wan0", "zone": "wan", "kind": "physical"},
            {"name": "lan0", "zone": "lan", "kind": "physical", "addresses": ["192.168.56.10/24"]},
        ],
    }
    zone_text = rules.render_firewall(cfg, [], [], zone_state, filter_rules=defaults)
    legacy_text = rules.render_firewall(cfg, [], [], None, filter_rules=defaults)
    check(
        "rendered default rulesets do not accept untracked traffic",
        "ct state { untracked } accept" not in zone_text
        and "Allow untracked input traffic" not in zone_text
        and "Allow untracked forwarded traffic" not in zone_text
        and "ct state { established, related } accept" in zone_text
        and 'iifname "wan0" drop comment "Block WAN traffic unless explicitly allowed"' in zone_text
        and "ct state { untracked } accept" not in legacy_text,
    )

    custom = rules.normalize_filter_rule(
        {
            "chain": "input",
            "action": "accept",
            "proto": "tcp",
            "dport": "443",
            "ct_state": ["untracked"],
        },
        [],
    )
    custom_line = rules._filter_line(custom)
    check(
        "untracked remains available for explicit custom rules",
        "untracked" in rules.CT_STATES
        and custom["ct_state"] == ["untracked"]
        and "ct state { untracked } tcp dport 443 accept" in custom_line,
        custom_line,
    )

    # ------------------------------------------------------ migration v28
    legacy_untracked = [
        {
            "id": "defconf-input-untracked",
            "chain": "input",
            "action": "accept",
            "proto": "any",
            "ct_state": ["untracked"],
            "family": "ipv4",
            "default": True,
        },
        {
            "id": "defconf-input-untracked-v6",
            "chain": "input",
            "action": "accept",
            "proto": "any",
            "ct_state": ["untracked"],
            "family": "ipv6",
            "default": True,
        },
        {
            "id": "defconf-forward-untracked",
            "chain": "forward",
            "action": "accept",
            "proto": "any",
            "ct_state": ["untracked"],
            "family": "ipv4",
            "default": True,
        },
        {
            "id": "defconf-forward-untracked-v6",
            "chain": "forward",
            "action": "accept",
            "proto": "any",
            "ct_state": ["untracked"],
            "family": "ipv6",
            "default": True,
        },
        {
            "id": "keep-custom",
            "chain": "forward",
            "action": "accept",
            "proto": "any",
            "ct_state": ["untracked"],
            "family": "ipv4",
            "default": False,
        },
    ]
    customized = copy.deepcopy(legacy_untracked[0])
    customized["source"] = "192.168.0.0/16"
    cleaned, removed = rules.remove_legacy_untracked_default_rules(
        legacy_untracked + [customized]
    )
    check(
        "cleanup helper removes only untouched legacy default untracked rules",
        removed == 4
        and [r["id"] for r in cleaned] == ["keep-custom", "defconf-input-untracked"],
        str([r["id"] for r in cleaned]),
    )

    with tempfile.TemporaryDirectory(prefix="scutarius-p88-mig-") as tmp:
        state_dir = Path(tmp)
        (state_dir / "schema.json").write_text(json.dumps({"version": 27}), encoding="utf-8")
        (state_dir / "filter-rules.json").write_text(
            json.dumps(legacy_untracked), encoding="utf-8"
        )
        version = migrations.ensure_current(state_dir)
        migrated = json.loads((state_dir / "filter-rules.json").read_text(encoding="utf-8"))
        check(
            "migration v28 removes legacy untracked defaults and keeps user rule",
            version == migrations.CURRENT_SCHEMA == 29
            and [r["id"] for r in migrated] == ["keep-custom"],
            str(migrated),
        )
        migrations.ensure_current(state_dir)
        migrated_again = json.loads((state_dir / "filter-rules.json").read_text(encoding="utf-8"))
        check("migration v28 is idempotent", migrated_again == migrated)

    with tempfile.TemporaryDirectory(prefix="scutarius-p88-fresh-") as tmp:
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
            "fresh migration seeds family-specific defaults without untracked accepts",
            version == 29
            and len(seeded) == 19
            and not any("untracked" in (r.get("ct_state") or []) for r in seeded)
            and all(r.get("family") in ("ipv4", "ipv6") for r in seeded),
            str(seeded)[:500],
        )

    # ------------------------------------------------------ docs / wiring
    mig_text = (APP / "migrations.py").read_text(encoding="utf-8")
    fw_html = (APP / "templates" / "firewall.html").read_text(encoding="utf-8")
    check(
        "schema migration and custom-rule UI wiring are present",
        "CURRENT_SCHEMA = 29" in mig_text
        and "def _migrate_v28" in mig_text
        and "def _migrate_v29" in mig_text
        and "('untracked', 'untracked')" in fw_html
        and "remove_legacy_untracked_default_rules" in (APP / "rules.py").read_text(encoding="utf-8"),
    )
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    agenda = (REPO / "AGENDA.md").read_text(encoding="utf-8")
    check(
        "changelog, READMEs, agenda, docs and wiki record Phase 88 / 0.8.53",
        "## 0.8.53" in changelog
        and "Phase 88" in changelog
        and "`0.8.53`" in (REPO / "README.md").read_text(encoding="utf-8")
        and "`0.8.53`" in (REPO / "README.en.md").read_text(encoding="utf-8")
        and "Phase 88" in agenda
        and "0.8.53" in agenda
        and all(
            "Phase 88" in (REPO / "docs" / name).read_text(encoding="utf-8")
            for name in ("ARCHITECTURE.md", "CAPABILITIES.md", "OPERATIONS.md")
        )
        and "Phase 88" in (REPO / "wiki" / "Betrieb-DE.md").read_text(encoding="utf-8")
        and "Phase 88" in (REPO / "wiki" / "Operations-EN.md").read_text(encoding="utf-8"),
    )

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 88 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
