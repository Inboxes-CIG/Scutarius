"""Phase 6 unit tests: Suricata IDS/IPS state, custom rules, firewall mode."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))

import migrations  # noqa: E402
import rules  # noqa: E402
import suricata as sur  # noqa: E402

failures: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


def expect_error(name: str, fn, exc_type=sur.SuricataError) -> None:
    try:
        fn()
    except exc_type as exc:
        check(name, True, str(exc))
    else:
        check(name, False, f"kein {exc_type.__name__}")


IFACES = ["wan0", "lan0", "br0", "lan0.20", "vxlan100", "wg0"]

# ------------------------------------------------------------- defaults/state
default = sur.default_state()
check(
    "default state is IPS on wan0 with no rules/disabled SIDs/drop categories",
    default
    == {
        "version": 3,
        "mode": "ips",
        "ids_interface": "wan0",
        "rules": [],
        "disabled_sids": [],
        "drop_categories": [],
    },
)
state = sur.normalize_state(default, IFACES)
check("default state normalizes", state["mode"] == "ips" and state["ids_interface"] == "wan0")
check(
    "default interface falls back to allowed when wan0 missing",
    sur.normalize_state({"mode": "ips"}, ["lan0", "wg0"])["ids_interface"] == "lan0",
)
ids_state = sur.normalize_state(
    {"mode": "ids", "ids_interface": "LAN0.20"}, IFACES
)
check("IDS state normalizes interface lowercase", ids_state["ids_interface"] == "lan0.20")
expect_error("invalid mode rejected", lambda: sur.normalize_state({"mode": "tap"}))
expect_error("lo is not allowed as IDS interface", lambda: sur.normalize_state({"mode": "ids", "ids_interface": "lo"}))
expect_error(
    "unknown IDS interface rejected when names provided",
    lambda: sur.normalize_state({"mode": "ids", "ids_interface": "eth9"}, IFACES),
)
expect_error(
    "invalid interface name rejected",
    lambda: sur.normalize_state({"mode": "ids", "ids_interface": "bad iface!"}),
)
expect_error("rules must be list", lambda: sur.normalize_state({"rules": "x"}))

# ------------------------------------------------------------------ rule fields
raw_rule = {
    "id": "r1",
    "action": "DROP",
    "proto": "HTTP",
    "src": "$home_net",
    "sport": "any",
    "direction": "->",
    "dst": "192.0.2.10/24",
    "dport": "80-90",
    "msg": "  Test Regel  ",
    "options": "content:\"TEST\"; http.uri; nocase",
    "sid": "1000001",
    "rev": "2",
    "enabled": "on",
}
rule = sur.normalize_rule(raw_rule)
check(
    "rule fields normalized",
    rule["action"] == "drop"
    and rule["proto"] == "http"
    and rule["src"] == "$HOME_NET"
    and rule["dst"] == "192.0.2.0/24"
    and rule["dport"] == "80-90"
    and rule["sport"] == "any"
    and rule["msg"] == "Test Regel"
    and rule["options"] == 'content:"TEST"; http.uri; nocase;'
    and rule["sid"] == 1000001
    and rule["rev"] == 2
    and rule["enabled"] is True,
    str(rule),
)
minimal = sur.normalize_rule({"msg": "Minimal", "sid": 1000000})
check(
    "minimal rule defaults",
    minimal["action"] == "alert"
    and minimal["proto"] == "ip"
    and minimal["src"] == "any"
    and minimal["sport"] == "any"
    and minimal["direction"] == "->"
    and minimal["dst"] == "any"
    and minimal["dport"] == "any"
    and minimal["options"] == ""
    and minimal["rev"] == 1
    and minimal["enabled"] is True
    and bool(minimal["id"]),
)
check(
    "IPv6 CIDR and bidirectional accepted",
    sur.normalize_rule(
        {"msg": "v6", "sid": 1000000, "src": "fd00::1/64", "dst": "2001:db8::/32", "direction": "<>"}
    )["src"]
    == "fd00::/64",
)
expect_error("invalid action rejected", lambda: sur.normalize_rule({"msg": "x", "sid": 1000000, "action": "allow"}))
expect_error("invalid protocol rejected", lambda: sur.normalize_rule({"msg": "x", "sid": 1000000, "proto": "bogus"}))
expect_error("invalid source network rejected", lambda: sur.normalize_rule({"msg": "x", "sid": 1000000, "src": "999.1.1.0/24"}))
expect_error("invalid destination network rejected", lambda: sur.normalize_rule({"msg": "x", "sid": 1000000, "dst": "not-a-net"}))
for bad_port in ("0", "65536", "100-50", "80,443", "abc"):
    expect_error(
        f"invalid port {bad_port!r} rejected",
        lambda bad_port=bad_port: sur.normalize_rule({"msg": "x", "sid": 1000000, "dport": bad_port}),
    )
expect_error("invalid direction rejected", lambda: sur.normalize_rule({"msg": "x", "sid": 1000000, "direction": "<-"}))
for bad_msg in ("", "a" * 161, 'quote " here', "semi;colon", "back\\slash", "line\nbreak"):
    expect_error(
        f"invalid msg {bad_msg[:12]!r} rejected",
        lambda bad_msg=bad_msg: sur.normalize_rule({"msg": bad_msg, "sid": 1000000}),
    )
for bad_opt in ('content:"x"; sid:5;', "rev:2;", "msg:\"x\";", "line\nbreak", "x" * 1001):
    expect_error(
        f"invalid options {bad_opt[:14]!r} rejected",
        lambda bad_opt=bad_opt: sur.normalize_rule({"msg": "x", "sid": 1000000, "options": bad_opt}),
    )
for bad_sid in (999999, 2000000, "abc", "1000000.5", None):
    expect_error(
        f"invalid SID {bad_sid!r} rejected",
        lambda bad_sid=bad_sid: sur.normalize_rule({"msg": "x", "sid": bad_sid}),
    )
for bad_rev in (0, 65536, "x"):
    expect_error(
        f"invalid revision {bad_rev!r} rejected",
        lambda bad_rev=bad_rev: sur.normalize_rule({"msg": "x", "sid": 1000000, "rev": bad_rev}),
    )

# state uniqueness / limits / suggest_sid
expect_error(
    "duplicate SID in state rejected",
    lambda: sur.normalize_state(
        {"rules": [{"msg": "a", "sid": 1000000}, {"msg": "b", "sid": 1000000}]},
        IFACES,
    ),
)
expect_error(
    "duplicate rule ID in state rejected",
    lambda: sur.normalize_state(
        {
            "rules": [
                {"id": "same", "msg": "a", "sid": 1000000},
                {"id": "same", "msg": "b", "sid": 1000001},
            ]
        },
        IFACES,
    ),
)
expect_error(
    "more than 500 rules rejected",
    lambda: sur.normalize_state(
        {"rules": [{"msg": "x", "sid": 1000000 + i} for i in range(501)]},
        IFACES,
    ),
)
check("suggest_sid on empty state", sur.suggest_sid(sur.default_state()) == 1000000)
st_mid = {
    "rules": [
        {"msg": "a", "sid": 1000000},
        {"msg": "b", "sid": 1000002},
    ]
}
check("suggest_sid continues after max SID", sur.suggest_sid(st_mid) == 1000003)
st_max = {"rules": [{"msg": "max", "sid": sur.SID_MAX}]}
check("suggest_sid finds gap at range start", sur.suggest_sid(st_max) == 1000000)

# ---------------------------------------------------------------- rendering
simple = sur.normalize_rule({"msg": "Hello", "sid": 1000000})
line_simple = sur.render_rule_line(simple)
check(
    "render_rule_line minimal",
    line_simple == 'alert ip any any -> any any (msg:"Hello"; sid:1000000; rev:1;)',
    line_simple,
)
line_opts = sur.render_rule_line(rule)
check(
    "render_rule_line with options/action",
    line_opts
    == 'drop http $HOME_NET any -> 192.0.2.0/24 80-90 (msg:"Test Regel"; content:"TEST"; http.uri; nocase; sid:1000001; rev:2;)',
    line_opts,
)
st_render = sur.normalize_state(
    {
        "rules": [
            {"msg": "Enabled Alert", "sid": 1000000, "options": 'content:"A";'},
            {"msg": "Disabled Drop", "sid": 1000001, "action": "drop", "enabled": False},
        ]
    },
    IFACES,
)
custom_text = sur.render_custom_rules(st_render)
check(
    "render_custom_rules includes header + enabled only",
    "GENERATED by scutarius (Phase 6)" in custom_text
    and 'msg:"Enabled Alert"' in custom_text
    and "Disabled Drop" not in custom_text
    and custom_text.endswith("\n"),
    custom_text,
)
empty_text = sur.render_custom_rules(sur.default_state())
check("render_custom_rules empty has comment", "(keine aktiven Custom-Regeln)" in empty_text)

# -------------------------------------------------------------- yaml/override
yaml_sample = (
    "%YAML 1.1\n"
    "default-rule-path: /var/lib/suricata/rules\n"
    "rule-files:\n"
    "  - suricata.rules\n"
    "\n"
    "classification-file: /etc/suricata/classification.config\n"
)
yaml_out = sur.ensure_custom_rule_file(yaml_sample)
check(
    "ensure_custom_rule_file inserts after existing rule list",
    "rule-files:\n  - suricata.rules\n  - /etc/suricata/rules/scutarius-custom.rules\n\nclassification-file:"
    in yaml_out,
    yaml_out,
)
check("ensure_custom_rule_file is idempotent", sur.ensure_custom_rule_file(yaml_out) == yaml_out)
yaml_existing = "rule-files:\n  - /etc/suricata/rules/scutarius-custom.rules\n  - suricata.rules\n"
check("ensure_custom_rule_file preserves existing entry", sur.ensure_custom_rule_file(yaml_existing) == yaml_existing)
yaml_none = "%YAML 1.1\noutputs: []\n"
yaml_none_out = sur.ensure_custom_rule_file(yaml_none)
check(
    "ensure_custom_rule_file appends block if rule-files missing",
    "rule-files:\n  - /etc/suricata/rules/scutarius-custom.rules" in yaml_none_out,
)
ov_ips = sur.render_systemd_override("ips", "wan0")
check(
    "systemd override IPS uses -q 0",
    "ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml -q 0" in ov_ips
    and "--af-packet" not in ov_ips
    and "Type=simple" in ov_ips,
)
ov_ids = sur.render_systemd_override("ids", "lan0.20")
check(
    "systemd override IDS uses --af-packet=<iface>",
    "ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml --af-packet=lan0.20" in ov_ids
    and "-q 0" not in ov_ids,
)
expect_error("override rejects invalid mode", lambda: sur.render_systemd_override("tap", "wan0"))
expect_error("override rejects invalid iface", lambda: sur.render_systemd_override("ids", "bad iface"))

# ---------------------------------------------------------------- SID collisions
sample_base = b"alert tcp any any -> any any (msg:\"a\"; sid:2000001; rev:1;)\nalert tcp any any -> any any (msg:\"b\"; sid:1000005; rev:1;)\n"
check(
    "base_sid_collisions detects overlaps",
    sur.base_sid_collisions(sample_base, [1000005, 1000006, 2000001]) == [1000005, 2000001],
)
check(
    "base_sid_collisions accepts str and no overlap",
    sur.base_sid_collisions(sample_base.decode(), [1000006]) == [],
)

# ------------------------------------------------------- firewall render mode
cfg = {
    "wan_if": "wan0",
    "lan_if": "lan0",
    "lan_net": "192.168.56.0/24",
    "wg_net": "10.10.0.0/24",
    "ipsec_pool": "10.20.0.0/24",
    "wg_port": 51820,
    "gui_port": 8443,
}
fw_ips = rules.render_firewall(cfg, [], [], None, suricata_ips=True)
fw_ids = rules.render_firewall(cfg, [], [], None, suricata_ips=False)
check(
    "firewall IPS mode includes NFQUEUE chain ips",
    "chain ips {" in fw_ips and "queue flags bypass to 0" in fw_ips and "chain forward {" in fw_ips,
)
check(
    "firewall IDS mode omits NFQUEUE chain",
    "chain ips" not in fw_ids
    and "queue flags bypass to 0" not in fw_ids
    and "Suricata IDS mode" in fw_ids
    and "chain forward {" in fw_ids
    and "policy drop;" in fw_ids,
)
zone_state = {
    "adopted": True,
    "zones": {
        "wan": {"management": False, "outbound": False},
        "lan": {"management": True, "outbound": True},
    },
    "interfaces": [
        {"name": "wan0", "kind": "physical", "zone": "wan"},
        {"name": "lan0", "kind": "physical", "zone": "lan"},
    ],
}
fw_z_ips = rules.render_firewall(cfg, [], [], zone_state, suricata_ips=True)
fw_z_ids = rules.render_firewall(cfg, [], [], zone_state, suricata_ips=False)
check("zone firewall IPS has queue", "queue flags bypass to 0" in fw_z_ips and "chain ips {" in fw_z_ips)
check("zone firewall IDS omits queue", "chain ips" not in fw_z_ids and "queue flags bypass to 0" not in fw_z_ids)

# ------------------------------------------------------ SID disable management
st_disabled = sur.normalize_state(
    {
        "mode": "ips",
        "ids_interface": "wan0",
        "rules": [],
        "disabled_sids": [
            {"sid": "2260000", "note": "  zu viele   False Positives ", "created_at": 1700000000},
            2019401,
        ],
    },
    IFACES,
)
check(
    "disabled_sids normalized, sorted and note cleaned",
    st_disabled["version"] == 3
    and st_disabled["disabled_sids"]
    == [
        {"sid": 2019401, "note": "", "created_at": 0},
        {"sid": 2260000, "note": "zu viele False Positives", "created_at": 1700000000},
    ],
    str(st_disabled["disabled_sids"]),
)
check(
    "old state v1 normalizes to version 3 with empty disabled_sids/drop categories",
    sur.normalize_state({"version": 1, "mode": "ips", "rules": []}, IFACES)["disabled_sids"] == []
    and sur.normalize_state({"version": 1}, IFACES)["version"] == 3
    and sur.normalize_state({"version": 1}, IFACES)["drop_categories"] == [],
)
expect_error(
    "duplicate disabled SID rejected",
    lambda: sur.normalize_state(
        {"disabled_sids": [{"sid": 2260000}, {"sid": "2260000"}]}, IFACES
    ),
)
expect_error(
    "disabled SID conflicting with custom rule rejected",
    lambda: sur.normalize_state(
        {
            "rules": [{"msg": "custom", "sid": 1000001}],
            "disabled_sids": [{"sid": 1000001}],
        },
        IFACES,
    ),
)
expect_error(
    "invalid disabled SID rejected",
    lambda: sur.normalize_state({"disabled_sids": [{"sid": 0}]}, IFACES),
)
expect_error(
    "invalid disabled note rejected",
    lambda: sur.normalize_state(
        {"disabled_sids": [{"sid": 2260000, "note": "bad\nnote"}]}, IFACES
    ),
)
expect_error(
    "too long disabled note rejected",
    lambda: sur.normalize_state(
        {"disabled_sids": [{"sid": 2260000, "note": "x" * 161}]}, IFACES
    ),
)
expect_error(
    "disabled_sids must be a list",
    lambda: sur.normalize_state({"disabled_sids": "2260000"}, IFACES),
)
empty_disable_text = sur.render_disable_conf(sur.default_state())
check(
    "render_disable_conf empty header",
    "GENERATED by scutarius" in empty_disable_text
    and "(keine deaktivierten SIDs)" in empty_disable_text
    and sur.parse_disable_sids(empty_disable_text) == set(),
)
disable_text = sur.render_disable_conf(st_disabled)
check(
    "render_disable_conf includes notes and SIDs",
    "# 2019401:" not in disable_text
    and "# 2260000: zu viele False Positives" in disable_text
    and "\n2019401\n" in disable_text
    and "\n2260000\n" in disable_text,
    disable_text,
)
check(
    "parse_disable_sids roundtrip",
    sur.parse_disable_sids(disable_text) == {2019401, 2260000},
)
check(
    "parse_disable_sids ignores comments/invalid lines",
    sur.parse_disable_sids("# 123\n2260000 # note\nbogus\n 2019401 \n") == {2019401, 2260000},
)
sample_base_text = (
    'alert tcp any any -> any any (msg:"Active Rule"; sid:2260000; rev:2;)\n'
    '# alert tcp any any -> any any (msg:"Disabled Rule"; sid:2019401; rev:1;)\n'
    'drop http any any -> any any (msg:"Escape \\"quote\\""; sid:2000001; rev:1;)\n'
    'alert ip any any -> any any (msg:"Another Active"; sid:2260001; rev:1;)\n'
)
check(
    "active_rule_sids ignores comments and returns active SIDs",
    sur.active_rule_sids(sample_base_text) == {2260000, 2000001, 2260001}
    and sur.active_rule_sids(sample_base_text.encode()) == {2260000, 2000001, 2260001},
)
with tempfile.TemporaryDirectory(prefix="scutarius-p6-base-") as tmp:
    base_path = Path(tmp) / "suricata.rules"
    base_path.write_text(sample_base_text, encoding="utf-8")
    looked_up = sur.lookup_base_rules([2260000, 2019401, 424242], base_path)
    check(
        "lookup_base_rules finds active/commented rules and message",
        looked_up[2260000]["msg"] == "Active Rule"
        and looked_up[2260000]["active"] is True
        and looked_up[2019401]["msg"] == "Disabled Rule"
        and looked_up[2019401]["active"] is False
        and 424242 not in looked_up,
    )
    by_sid = sur.search_base_rules("2260000", path=base_path)
    check(
        "search_base_rules by exact SID ranks first",
        len(by_sid) == 1 and by_sid[0]["sid"] == 2260000 and by_sid[0]["action"] == "alert",
    )
    by_text = sur.search_base_rules("disabled rule", path=base_path)
    check(
        "search_base_rules by message text",
        len(by_text) == 1 and by_text[0]["sid"] == 2019401 and by_text[0]["active"] is False,
    )
    by_partial = sur.search_base_rules("226", path=base_path)
    check(
        "search_base_rules by SID prefix/substring",
        [item["sid"] for item in by_partial] == [2260000, 2260001],
    )
    check(
        "search_base_rules empty query",
        sur.search_base_rules("   ", path=base_path) == [],
    )

# ------------------------------------------------------------------ migration
with tempfile.TemporaryDirectory(prefix="scutarius-p6-mig-") as tmp:
    state_dir = Path(tmp)
    (state_dir / "schema.json").write_text(json.dumps({"version": 6}), encoding="utf-8")
    (state_dir / "suricata.json").write_text(
        json.dumps(
            {
                "version": 1,
                "mode": "ids",
                "ids_interface": "lan0",
                "rules": [{"id": "legacy", "msg": "Legacy", "sid": 1000000}],
            }
        ),
        encoding="utf-8",
    )
    (state_dir / "routing.json").write_text('{"version": 1}', encoding="utf-8")
    version = migrations.ensure_current(state_dir)
    mig_schema = json.loads((state_dir / "schema.json").read_text(encoding="utf-8"))
    mig_sur = json.loads((state_dir / "suricata.json").read_text(encoding="utf-8"))
    check(
        "migration v7 bumps schema and upgrades suricata state v1->v3",
        version == migrations.CURRENT_SCHEMA
        and mig_schema["version"] == migrations.CURRENT_SCHEMA
        and version >= 7
        and mig_sur["version"] == 3
        and mig_sur["mode"] == "ids"
        and mig_sur["ids_interface"] == "lan0"
        and len(mig_sur["rules"]) == 1
        and mig_sur["disabled_sids"] == []
        and mig_sur["drop_categories"] == [],
        str(mig_sur),
    )
    backups = list((state_dir / "migration-backups").glob("schema-before-*"))
    check("migration v7 creates backup with existing state", bool(backups))
    if backups:
        check(
            "migration v7 backup contains suricata.json + routing.json",
            (backups[0] / "suricata.json").exists()
            and (backups[0] / "routing.json").exists(),
        )

print()
if failures:
    print("FAILURES:", ", ".join(failures))
    raise SystemExit(1)
print("All Phase 6 unit tests passed.")
