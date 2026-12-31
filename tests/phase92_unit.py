"""Phase 92 unit tests: WAN-zone defaults, HIP removal, schema 29 and growing lists."""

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
        print(f"FAIL {name} {str(detail)[:1800]}")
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
    blocklog = load("blocklog")
    check("product version is 0.8.53", config.PRODUCT_VERSION == "0.8.53", config.PRODUCT_VERSION)

    # ----------------------------------------------------- default rules
    defaults = rules.default_filter_rules(["wan0"])
    ids = [rule["id"] for rule in defaults]
    by_id = {rule["id"]: rule for rule in defaults}
    check(
        "default rules are reduced to 19 without HIP rules",
        len(defaults) == 19
        and len(set(ids)) == len(ids)
        and "defconf-forward-hip" not in ids
        and "defconf-forward-hip-v6" not in ids
        and "defconf-forward-hip" not in rules.DEFAULT_RULE_DESCRIPTIONS
        and not any(rule.get("proto") == "hip" for rule in defaults),
        str(ids),
    )
    zone_ids = (
        "defconf-forward-invalid",
        "defconf-forward-invalid-v6",
        "defconf-forward-established",
        "defconf-forward-established-v6",
        "defconf-forward-wan-drop",
        "defconf-forward-wan-drop-v6",
    )
    check(
        "forward invalid, established and WAN drop use source zone WAN by default",
        all(rule_id in by_id for rule_id in zone_ids)
        and all(
            by_id[rule_id]["source_zone"] == "wan" and by_id[rule_id]["iif"] == ""
            for rule_id in zone_ids
        )
        and by_id["defconf-forward-wan-drop"]["family"] == "ipv4"
        and by_id["defconf-forward-wan-drop-v6"]["family"] == "ipv6"
        and all(
            rule_id in ("defconf-forward-wan-drop", "defconf-forward-wan-drop-v6")
            for rule_id in ids
            if rule_id.startswith("defconf-forward-wan-drop")
        ),
        str([(rule_id, by_id[rule_id].get("source_zone"), by_id[rule_id].get("iif")) for rule_id in zone_ids]),
    )
    check(
        "default rules include one IPv4/IPv6 WAN zone drop pair regardless of WAN list",
        [(r["id"], r["family"], r["source_zone"]) for r in defaults if r["hook"] == "forward_wan_drop"]
        == [("defconf-forward-wan-drop", "ipv4", "wan"), ("defconf-forward-wan-drop-v6", "ipv6", "wan")]
        and rules.default_filter_rules(["wan0", "wan1"]) == defaults,
    )

    cfg = {
        "wan_if": "wan0",
        "lan_if": "lan0",
        "lan_net": "192.168.56.0/24",
        "gui_port": 8443,
        "ipsec_configured": False,
    }
    state = {
        "adopted": True,
        "zones": {
            "wan": {"outbound": False, "management": False},
            "lan": {"outbound": True, "management": True},
        },
        "interfaces": [
            {"name": "wan0", "zone": "wan", "kind": "physical"},
            {"name": "wan1", "zone": "wan", "kind": "physical"},
            {"name": "lan0", "zone": "lan", "kind": "physical", "addresses": ["192.168.56.10/24"]},
        ],
        "management": {"interface": "lan0", "ip": "192.168.56.10"},
    }
    text = rules.render_firewall(cfg, [], [], state=state, filter_rules=copy.deepcopy(defaults))
    fwd = text.split("chain forward {", 1)[1].split("chain output {", 1)[0]
    check(
        "zone defaults render as a WAN interface set and HIP is absent",
        'iifname { "wan0", "wan1" } ct state { invalid } drop comment "Drop invalid forward connection state"' in fwd
        and 'iifname { "wan0", "wan1" } ct state { established, related } accept comment "Allow established and related forward"' in fwd
        and 'iifname { "wan0", "wan1" } drop comment "Block WAN traffic unless explicitly allowed"' in fwd
        and "meta l4proto 139" not in fwd
        and "Allow HIP protocol 139" not in fwd,
        fwd[:2200],
    )
    legacy_text = rules.render_firewall(cfg, [], [], None, filter_rules=copy.deepcopy(defaults))
    legacy_fwd = legacy_text.split("chain forward {", 1)[1].split("chain output {", 1)[0]
    check(
        "legacy rendering resolves the WAN zone fallback to wan_if",
        'iifname "wan0" ct state { invalid } drop comment "Drop invalid forward connection state"' in legacy_fwd
        and 'iifname "wan0" ct state { established, related } accept comment "Allow established and related forward"' in legacy_fwd
        and 'iifname "wan0" drop comment "Block WAN traffic unless explicitly allowed"' in legacy_fwd,
    )

    # --------------------------------------------------------- migration
    legacy = copy.deepcopy(defaults)
    migrated_legacy: list[dict] = []
    for rule in legacy:
        if rule["id"] in (
            "defconf-forward-invalid",
            "defconf-forward-invalid-v6",
            "defconf-forward-established",
            "defconf-forward-established-v6",
        ):
            rule["source_zone"] = ""
        if rule["id"] == "defconf-forward-wan-drop":
            rule["id"] = "defconf-forward-wan-drop-wan0"
            rule["source_zone"] = ""
            rule["iif"] = "wan0"
            migrated_legacy.append(rule)
            dup = dict(rule)
            dup["id"] = "defconf-forward-wan-drop-wan1"
            dup["iif"] = "wan1"
            migrated_legacy.append(dup)
            continue
        if rule["id"] == "defconf-forward-wan-drop-v6":
            rule["id"] = "defconf-forward-wan-drop-wan0-v6"
            rule["source_zone"] = ""
            rule["iif"] = "wan0"
        migrated_legacy.append(rule)
    migrated_legacy.extend(
        [
            {
                "id": "defconf-forward-hip",
                "family": "ipv4",
                "chain": "forward",
                "action": "accept",
                "proto": "hip",
                "desc": "Allow HIP protocol 139",
                "default": True,
                "enabled": True,
                "hook": "forward_auth",
                "stage": "post",
            },
            {
                "id": "defconf-forward-hip-v6",
                "family": "ipv6",
                "chain": "forward",
                "action": "accept",
                "proto": "hip",
                "desc": "Allow HIP protocol 139",
                "default": True,
                "enabled": True,
                "hook": "forward_auth",
                "stage": "post",
            },
            {
                "id": "custom-hip",
                "family": "ipv4",
                "chain": "forward",
                "action": "accept",
                "proto": "hip",
                "desc": "Eigene HIP-Regel",
                "default": False,
                "enabled": True,
            },
        ]
    )
    cleaned, changed = rules.migrate_default_filter_rules_v29(migrated_legacy)
    cleaned_by_id = {rule["id"]: rule for rule in cleaned}
    cleaned_ids = [rule["id"] for rule in cleaned]
    check(
        "migration helper removes HIP defaults and converts legacy WAN rules to zone WAN",
        changed > 0
        and "defconf-forward-hip" not in cleaned_ids
        and "defconf-forward-hip-v6" not in cleaned_ids
        and "custom-hip" in cleaned_ids
        and "defconf-forward-wan-drop-wan0" not in cleaned_ids
        and "defconf-forward-wan-drop-wan1" not in cleaned_ids
        and "defconf-forward-wan-drop-wan0-v6" not in cleaned_ids
        and cleaned_ids.count("defconf-forward-wan-drop") == 1
        and cleaned_ids.count("defconf-forward-wan-drop-v6") == 1
        and all(
            cleaned_by_id[rule_id]["source_zone"] == "wan" and cleaned_by_id[rule_id]["iif"] == ""
            for rule_id in zone_ids
        ),
        str(cleaned_ids),
    )
    cleaned_again, changed_again = rules.migrate_default_filter_rules_v29(cleaned)
    check("migration helper is idempotent", changed_again == 0 and cleaned_again == cleaned)

    with tempfile.TemporaryDirectory(prefix="scutarius-p92-mig-") as tmp:
        state_dir = Path(tmp)
        (state_dir / "schema.json").write_text(json.dumps({"version": 28}), encoding="utf-8")
        (state_dir / "filter-rules.json").write_text(json.dumps(migrated_legacy), encoding="utf-8")
        version = migrations.ensure_current(state_dir)
        migrated = json.loads((state_dir / "filter-rules.json").read_text(encoding="utf-8"))
        m_by_id = {rule["id"]: rule for rule in migrated}
        backups = list((state_dir / "migration-backups").glob("schema-before-*"))
        check(
            "migration v29 updates existing state to schema 29",
            version == migrations.CURRENT_SCHEMA == 29
            and bool(backups)
            and "defconf-forward-hip" not in m_by_id
            and "defconf-forward-hip-v6" not in m_by_id
            and "custom-hip" in m_by_id
            and m_by_id["defconf-forward-wan-drop"]["source_zone"] == "wan"
            and m_by_id["defconf-forward-wan-drop"]["iif"] == ""
            and m_by_id["defconf-forward-wan-drop-v6"]["source_zone"] == "wan"
            and m_by_id["defconf-forward-invalid"]["source_zone"] == "wan"
            and m_by_id["defconf-forward-established-v6"]["source_zone"] == "wan",
            str(migrated)[:1800],
        )
        migrations.ensure_current(state_dir)
        migrated_again = json.loads((state_dir / "filter-rules.json").read_text(encoding="utf-8"))
        check("migration v29 is idempotent", migrated_again == migrated)

    mig_text = (APP / "migrations.py").read_text(encoding="utf-8")
    install_sh = (REPO / "provision" / "install.sh").read_text(encoding="utf-8")
    verify_sh = (REPO / "provision" / "verify.sh").read_text(encoding="utf-8")
    check(
        "schema 29 and block log labels are wired",
        "CURRENT_SCHEMA = 29" in mig_text
        and "def _migrate_v29" in mig_text
        and "migrate_default_filter_rules_v29" in mig_text
        and ".version >= 29" in install_sh
        and ".version >= 29" in verify_sh
        and blocklog.reason_label("default-defconf-forward-wan-drop")
        == "Standardregel: WAN-Forward ohne DNAT/Erlaubnis"
        and blocklog.reason_label("default-defconf-forward-wan-drop-wan0")
        == "Standardregel: WAN-Forward ohne DNAT/Erlaubnis"
        and blocklog.reason_label("default-defconf-forward-wan-drop-v6")
        == "Standardregel: WAN-Forward ohne DNAT/Erlaubnis",
    )

    # ------------------------------------------------- UI growing lists
    firewall_html = (APP / "templates" / "firewall.html").read_text(encoding="utf-8")
    style_css = (APP / "static" / "style.css").read_text(encoding="utf-8")
    check(
        "filter, srcnat and dstnat tables grow with content without inner scroll height",
        firewall_html.count('class="ds-table-wrap ds-table-wrap--grow"') == 3
        and 'class="ds-table-wrap ds-table-wrap--grow">\n    <table class="ds-table reorder-table" data-ds-table="fw-filter"' in firewall_html
        and 'class="ds-table-wrap ds-table-wrap--grow">\n    <table class="ds-table reorder-table" data-ds-table="fw-srcnat"' in firewall_html
        and 'class="ds-table-wrap ds-table-wrap--grow">\n    <table class="ds-table reorder-table" data-ds-table="fw-dstnat"' in firewall_html
        and ".ds-table-wrap--grow { max-height: none; }" in style_css
        and "max-height: min(68vh, 680px);" in style_css,
    )

    # ------------------------------------------------------------ docs
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    agenda = (REPO / "AGENDA.md").read_text(encoding="utf-8")
    readme_de = (REPO / "README.md").read_text(encoding="utf-8")
    readme_en = (REPO / "README.en.md").read_text(encoding="utf-8")
    check(
        "changelog, READMEs, agenda, docs and wiki record Phase 92 / 0.8.53",
        "## 0.8.53" in changelog
        and "Phase 92" in changelog
        and "`0.8.53`" in readme_de
        and "`0.8.53`" in readme_en
        and "Phase 92" in agenda
        and "0.8.53" in agenda
        and "0.8.53" in (REPO / "wiki" / "Home.md").read_text(encoding="utf-8")
        and all(
            "Phase 92" in (REPO / "docs" / name).read_text(encoding="utf-8")
            for name in ("ARCHITECTURE.md", "CAPABILITIES.md", "OPERATIONS.md")
        ),
    )

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 92 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
