"""Phase 44 unit tests: default firewall rules as editable GUI rules and
Geo-IP save/auto-update flow.
"""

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
    i18n = load("i18n")
    i18n_catalog = load("i18n_catalog")

    # ------------------------------------------- editable default rules
    defaults = rules.default_filter_rules(["wan0"])
    ids = [rule["id"] for rule in defaults]
    check(
        "default rules are individual normalized rules",
        len(defaults) == 19 and len(set(ids)) == len(ids)
        and all(rule["default"] is True and rule["enabled"] is True for rule in defaults)
        and all(rule.get("family") in ("ipv4", "ipv6") for rule in defaults),
        str(len(defaults)),
        )
    hooks = {hook: [r for r in defaults if r["hook"] == hook] for hook in rules.DEFAULT_RULE_HOOKS}
    check(
        "default rules cover all hooks with expected counts",
        len(hooks["input_pre"]) == 2
        and len(hooks["input_post"]) == 7
        and len(hooks["forward_pre"]) == 5
        and len(hooks["forward_auth"]) == 3
        and len(hooks["forward_wan_drop"]) == 2,
        str({k: len(v) for k, v in hooks.items()}),
    )
    check(
        "default rules include ICMP, DHCPv6, bad_ipv6, hoplimit and WAN zone drop without HIP",
        any(r["id"] == "defconf-input-icmp" and "echo-request" in r["icmp_types"] for r in defaults)
        and any(r["id"] == "defconf-input-dhcpv6-client" and r["source"] == "fe80::/10" for r in defaults)
        and not any(r["id"].startswith("defconf-forward-hip") or r["proto"] == "hip" for r in defaults)
        and any(r["id"] == "defconf-forward-bad-ipv6-src" and r["source"] == "@bad_ipv6" for r in defaults)
        and any(r["id"] == "defconf-forward-hoplimit1" and r["hoplimit"] == 1 for r in defaults)
        and any(r["id"] == "defconf-forward-invalid" and r["source_zone"] == "wan" for r in defaults)
        and any(r["id"] == "defconf-forward-established-v6" and r["source_zone"] == "wan" for r in defaults)
        and any(r["id"] == "defconf-forward-wan-drop" and r["source_zone"] == "wan" and r["iif"] == "" and r["family"] == "ipv4" for r in defaults)
        and any(r["id"] == "defconf-forward-wan-drop-v6" and r["source_zone"] == "wan" and r["iif"] == "" and r["family"] == "ipv6" for r in defaults),
    )
    defaults_two = rules.default_filter_rules(["wan0", "wan1"])
    check(
        "default rules create one IPv4+IPv6 WAN zone drop pair",
        defaults_two == defaults
        and [(r["id"], r["family"], r["source_zone"]) for r in defaults_two if r["hook"] == "forward_wan_drop"]
        == [("defconf-forward-wan-drop", "ipv4", "wan"), ("defconf-forward-wan-drop-v6", "ipv6", "wan")],
    )

    # normalize special fields validation
    special = rules.normalize_filter_rule(
        {
            "id": "x",
            "chain": "forward",
            "action": "drop",
            "proto": "icmpv6",
            "icmp_types": "echo-request, time-exceeded",
            "hoplimit": "1",
            "source": "@bad_ipv6",
        },
        [],
    )
    check(
        "filter rule normalize supports icmp types, hoplimit and @bad_ipv6",
        special["icmp_types"] == "echo-request, time-exceeded"
        and special["hoplimit"] == 1
        and special["source"] == "@bad_ipv6"
        and special["default"] is False,
        str(special),
    )
    for bad_rule, label in (
        ({"chain": "input", "proto": "tcp", "icmp_types": "echo-request"}, "icmp types require icmp"),
        ({"chain": "input", "proto": "icmp", "icmp_types": "bogus"}, "invalid icmp type rejected"),
        ({"chain": "forward", "proto": "icmpv6", "hoplimit": "300"}, "hoplimit range"),
        ({"chain": "forward", "source": "@other"}, "unknown internal set rejected"),
    ):
        try:
            rules.normalize_filter_rule(bad_rule, [])
            rejected = False
        except rules.RuleError:
            rejected = True
        check(f"filter rule validation: {label}", rejected)

    # rendering with default rules preserves hook positions
    cfg = {
        "wan_if": "wan0",
        "lan_if": "lan0",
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
            {"name": "wan0", "kind": "physical", "zone": "wan", "addresses": ["203.0.113.2/24"],
             "dhcp4": False, "dhcp_server": {"enabled": False}, "dns": {"enabled": False}},
            {"name": "lan0", "kind": "physical", "zone": "lan", "addresses": ["192.168.56.1/24"],
             "dhcp4": False, "dhcp_server": {"enabled": True, "start": "192.168.56.100",
             "end": "192.168.56.200", "lease": "12h"}, "dns": {"enabled": True}},
        ],
        "management": {"interface": "lan0", "ip": "192.168.56.1"},
    }
    user_rule = rules.normalize_filter_rule(
        {"id": "u1", "chain": "forward", "action": "accept", "proto": "tcp",
         "iif": "lan0", "oif": "wan0", "dport": "443", "desc": "User HTTPS"},
        [],
    )
    text = rules.render_firewall(
        cfg, [], [], state=state, filter_rules=copy.deepcopy(defaults) + [user_rule]
    )
    check(
        "rendered defaults keep own descriptions and comments",
        "ct state { invalid } drop comment \"Drop invalid forward connection state\"" in text
        and "ip6 saddr @bad_ipv6 drop comment \"Drop reserved or invalid IPv6 sources\"" in text
        and "ip6 daddr @bad_ipv6 drop comment \"Drop reserved or invalid IPv6 destinations\"" in text
        and "ip6 hoplimit 1 meta l4proto ipv6-icmp drop comment \"Drop ICMPv6 with hop limit 1\"" in text
        and "icmp type { echo-request, destination-unreachable, time-exceeded, parameter-problem } accept" in text
        and "ip6 saddr fe80::/10 udp dport 546 accept comment \"Allow DHCPv6 client replies\"" in text
        and "meta l4proto 139 accept comment \"Allow HIP protocol 139\"" not in text
        and 'iifname "wan0" ct state { invalid } drop comment "Drop invalid forward connection state"' in text
        and 'iifname "wan0" ct state { established, related } accept comment "Allow established and related forward"' in text
        and "iifname \"wan0\" drop comment \"Block WAN traffic unless explicitly allowed\"" in text,
    )
    fwd = text.split("chain forward {", 1)[1]
    check(
        "default forward hooks keep pre/user/auth/wan-drop order",
        fwd.index("ip6 hoplimit 1 meta l4proto ipv6-icmp drop")
        < fwd.index("# --- user filter rules (chain forward) ---")
        < fwd.index("iifname \"lan0\" oifname \"wan0\" tcp dport 443 accept comment \"User HTTPS\"")
        < fwd.index("ct state { established, related } accept")
        < fwd.index("iifname \"lan0\" oifname \"wan0\" accept")
        < fwd.index("iifname \"wan0\" drop comment \"Block WAN traffic unless explicitly allowed\"")
        < fwd.index("counter comment \"unmatched forward\""),
        fwd[:3000],
    )
    disabled = copy.deepcopy(defaults)
    for rule in disabled:
        if rule["id"] in ("defconf-forward-invalid", "defconf-forward-invalid-v6"):
            rule["enabled"] = False
    text_disabled = rules.render_firewall(
        cfg, [], [], state=state, filter_rules=disabled
    )
    check(
        "disabling a default rule removes only that rule",
        "Drop invalid forward connection state" not in text_disabled.split("chain forward {", 1)[1].split("chain output {", 1)[0]
        and "Allow ICMPv6 forwarding" in text_disabled,
    )
    edited = copy.deepcopy(defaults)
    for rule in edited:
        if rule["id"] in ("defconf-input-traceroute", "defconf-input-traceroute-v6"):
            rule["action"] = "drop"
            rule["desc"] = "Custom traceroute"
    text_edited = rules.render_firewall(cfg, [], [], state=state, filter_rules=edited)
    check(
        "editing a default rule changes its rendered action",
        "udp dport 33434-33534 drop comment \"Custom traceroute\"" in text_edited
        and "udp dport 33434-33534 accept comment \"Allow UDP traceroute probes\"" not in text_edited,
    )

    # merge/restore
    existing_user = [
        {"id": "user-1", "chain": "input", "action": "accept", "proto": "tcp", "dport": "22"}
    ]
    merged, added = rules.merge_default_filter_rules(existing_user, ["wan0"])
    check(
        "merge seeds defaults before/after existing user rules",
        added == 19
        and merged[0]["id"] == "defconf-input-invalid"
        and any(r["id"] == "user-1" for r in merged)
        and merged[-1]["id"] == "defconf-forward-wan-drop-v6"
        and [r["id"] for r in merged].index("defconf-forward-wan-drop")
        > [r["id"] for r in merged].index("user-1")
        > [r["id"] for r in merged].index("defconf-input-invalid"),
        str([r["id"] for r in merged[:3]]) + "..." + str(merged[-1]["id"]),
    )
    modified = copy.deepcopy(defaults)
    for rule in modified:
        if rule["id"] == "defconf-input-icmp":
            rule["desc"] = "Eigene Anpassung"
    modified = [r for r in modified if r["id"] != "defconf-forward-icmpv6"]
    merged2, added2 = rules.merge_default_filter_rules(modified, ["wan0"])
    check(
        "restore adds only missing default rules without overwriting edits",
        added2 == 1
        and len(merged2) == len(defaults)
        and next(r for r in merged2 if r["id"] == "defconf-input-icmp")["desc"] == "Eigene Anpassung"
        and any(r["id"] == "defconf-forward-icmpv6" for r in merged2),
    )

    # ------------------------------------------------ migration schema 25
    with tempfile.TemporaryDirectory(prefix="scutarius-p44-mig-") as tmp:
        state_dir = Path(tmp)
        (state_dir / "schema.json").write_text(json.dumps({"version": 24}), encoding="utf-8")
        (state_dir / "geoip.json").write_text(json.dumps({"version": 1, "enabled": False, "countries": [], "feeds": {}}), encoding="utf-8")
        (state_dir / "config.json").write_text(json.dumps({"wan_if": "wan0"}), encoding="utf-8")
        (state_dir / "interfaces.json").write_text(
            json.dumps({"adopted": True, "interfaces": [
                {"name": "enp1s0", "zone": "wan"},
                {"name": "enp2s0", "zone": "lan"},
            ]}),
            encoding="utf-8",
        )
        existing = [
            {"id": "keep", "chain": "input", "action": "accept", "proto": "tcp", "dport": "22", "desc": "Keep"}
        ]
        (state_dir / "filter-rules.json").write_text(json.dumps(existing), encoding="utf-8")
        version = migrations.ensure_current(state_dir)
        seeded = json.loads((state_dir / "filter-rules.json").read_text(encoding="utf-8"))
        ids = [r["id"] for r in seeded]
        check(
            "migration v25 seeds defaults with WAN zone rules and keeps user rules",
            version == migrations.CURRENT_SCHEMA == 29
            and "defconf-forward-wan-drop" in ids
            and "defconf-forward-wan-drop-v6" in ids
            and "defconf-forward-wan-drop-enp1s0" not in ids
            and "defconf-forward-hip" not in ids
            and "keep" in ids
            and ids.index("defconf-input-invalid") < ids.index("keep") < ids.index("defconf-forward-established"),
            str(ids[:5]),
        )
        # Running again must be idempotent.
        migrations.ensure_current(state_dir)
        seeded2 = json.loads((state_dir / "filter-rules.json").read_text(encoding="utf-8"))
        check("migration v25 is idempotent", seeded2 == seeded)

    # --------------------------------------------- GUI / Geo-IP wiring
    main_py = (APP / "main.py").read_text(encoding="utf-8")
    fw_html = (APP / "templates" / "firewall.html").read_text(encoding="utf-8")
    geo_html = (APP / "templates" / "geoip.html").read_text(encoding="utf-8")
    root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
    check(
        "firewall GUI exposes default rules individually with edit/restore",
        "Standardregeln wiederherstellen" in fw_html
        and 'action="/firewall/filter/defaults"' in fw_html
        and "r.get('default')" in fw_html
        and 'name="icmp_types"' in fw_html
        and 'name="hoplimit"' in fw_html
        and "HIP (IP-Protokoll 139)" in fw_html
        and '@app.post("/firewall/filter/defaults")' in main_py
        and '"icmp_types": str(form.get("icmp_types"' in main_py
        and 'candidate["hook"] = str(existing.get("hook")' in main_py,
    )
    check(
        "Geo-IP page shows warnings and saves auto-fetch missing feeds",
        "geo_warnings" in geo_html
        and "fehlende Länder-Feeds automatisch geladen" in geo_html
        and 'input_text="missing"' in main_py
        and 'mode == "missing"' in root_py
        and "def geoip_update(mode: str" in root_py
        and "Standardregeln sind bereits vorhanden" in main_py,
    )
    check(
        "default rule and Geo-IP messages have English translations",
        i18n.translate_runtime("Alle Standardregeln sind bereits vorhanden", "en")
        == "All default rules are already present"
        and i18n.translate_runtime("Standardregeln wiederhergestellt (3 hinzugefuegt)", "en")
        == "Default rules restored (3 added)"
        and i18n.translate_runtime(
            "Geo-IP ist deaktiviert: Häkchen 'Geo-IP-Filter aktiv' setzen und speichern, damit die Regeln wirken.",
            "en",
        ).startswith("Geo-IP is disabled"),
        i18n.translate_runtime("Standardregeln wiederhergestellt (3 hinzugefuegt)", "en"),
    )
    check(
        "template catalog has all new firewall/geoip texts",
        "Standardregeln wiederherstellen" in i18n_catalog.TEXT_EN
        and "ICMP-Typen (nur ICMP/ICMPv6, kommagetrennt, optional)" in i18n_catalog.TEXT_EN
        and "Beim Speichern mit aktiviertem Filter werden fehlende Länder-Feeds automatisch geladen und die Firewall neu angewendet. Die Netze der ausgewählten Länder werden von ipdeny.com geladen und als nftables-Sets"
        in i18n_catalog.TEXT_EN,
    )

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 44 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
