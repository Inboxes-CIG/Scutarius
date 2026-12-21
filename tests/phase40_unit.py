"""Phase 40 unit tests: IP blocklists and Suricata rule category drop overrides."""

from __future__ import annotations

import json
import re
import sys
import tempfile
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))
import blocklists as bl  # noqa: E402
import migrations  # noqa: E402
import rules  # noqa: E402
import suricata as sur  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


# --------------------------------------------------------------- blocklists
default_bl = bl.default_state()
check(
    "blocklist default state seeds common feeds disabled with no entries",
    default_bl["version"] == 1
    and len(default_bl["lists"]) >= 4
    and all(not item["enabled"] and item["entries"] == [] for item in default_bl["lists"])
    and {item["id"] for item in default_bl["lists"]} >= {
        "firehol_level1",
        "spamhaus_drop",
        "spamhaus_dropv6",
        "feodo_ip",
    }
    and bl.normalize_state(default_bl) == default_bl
    and bl.effective_entries(default_bl) == ([], []),
    str(default_bl),
)
check(
    "blocklist normalize_state({}) accepts an explicitly empty list",
    bl.normalize_state({}) == {"version": 1, "lists": []},
)

parsed4 = bl.parse_blocklist(
    """# sample feed
1.2.3.4
1.2.3.4/32
1.2.3.0/25
1.2.3.128/25 ; Spamhaus SBL test
192.168.1.0/24
10.0.0.0/8
0.0.0.0/0
not-an-ip
0.0.0.0 ads.example.com
""",
    "ipv4",
)
check(
    "IPv4 blocklist parser collapses networks and skips private/invalid entries",
    parsed4["entries"] == ["1.2.3.0/24"]
    and parsed4["skipped"] >= 5
    and parsed4["truncated"] is False
    and parsed4["lines"] >= 9,
    str(parsed4),
)
parsed6 = bl.parse_blocklist(
    "2606:4700::/48\n2001:db8::/32\nfd00::/8\n1.2.3.0/24\n",
    "ipv6",
)
check(
    "IPv6 blocklist parser filters family/private/reserved",
    parsed6["entries"] == ["2606:4700::/48"] and parsed6["skipped"] == 3,
    str(parsed6),
)
truncated = bl.parse_blocklist(
    "\n".join(f"8.{a}.{b}.0/24" for a in range(1, 8) for b in range(1, 20)),
    "ipv4",
    max_entries=3,
)
check(
    "blocklist parser enforces max entries/truncation flag",
    len(truncated["entries"]) <= 3 and truncated["truncated"] is True,
    str(truncated)[:300],
)

source = bl.normalize_source(
    {
        "id": "feed1",
        "name": "Test Feed",
        "url": "https://example.org/list.txt",
        "family": "ipv4",
        "enabled": True,
        "entries": ["1.2.3.4/32", "1.2.3.0/24", "192.168.1.0/24"],
    }
)
check(
    "blocklist source normalizes/collapses and strips private entries",
    source["entries"] == ["1.2.3.0/24"] and source["family"] == "ipv4",
    str(source),
)
bad_cases = [
    ("javascript scheme rejected", {"name": "X", "url": "javascript:alert(1)", "family": "ipv4"}),
    ("URL credentials rejected", {"name": "X", "url": "https://u:p@example.org/x", "family": "ipv4"}),
    ("bad family rejected", {"name": "X", "url": "https://example.org/x", "family": "ipv5"}),
    ("family mismatch rejected", {"name": "X", "url": "https://example.org/x", "family": "ipv4", "entries": ["2606:4700::/48"]}),
]
for label, raw in bad_cases:
    try:
        bl.normalize_source({**raw, "id": "bad1"})
    except bl.BlocklistError:
        check(label, True)
    else:
        check(label, False, "kein Fehler")

state = bl.normalize_state(
    {
        "lists": [
            {
                "id": "list_one",
                "name": "One",
                "url": "https://example.org/one.txt",
                "family": "ipv4",
                "enabled": True,
                "updated_at": 1700000000,
                "entries": ["1.2.3.0/24", "5.6.7.8"],
            },
            {
                "id": "list_two",
                "name": "Two",
                "url": "https://example.org/two.txt",
                "family": "ipv4",
                "enabled": False,
                "entries": ["9.9.9.9"],
            },
            {
                "id": "list_six",
                "name": "Six",
                "url": "https://example.org/six.txt",
                "family": "ipv6",
                "enabled": True,
                "entries": ["2606:4700::/48"],
            },
        ]
    }
)
v4, v6 = bl.effective_entries(state)
summary = bl.summary(state)
check(
    "effective blocklist entries honor enabled flag and family",
    "1.2.3.0/24" in v4 and "5.6.7.8" in v4 and "9.9.9.9" not in v4
    and v6 == ["2606:4700::/48"],
    f"{v4} {v6}",
)
check(
    "blocklist summary counts lists/entries/errors/last update",
    summary["lists"] == 3
    and summary["enabled"] == 2
    and summary["entries_ipv4"] == len(v4)
    and summary["entries_ipv6"] == 1
    and summary["last_update"] == 1700000000,
    str(summary),
)
check(
    "presets include curated IP feeds with valid schema/URLs",
    len(bl.PRESETS) >= 3
    and all(p.get("key") and p.get("name") and p.get("family") in bl.FAMILIES for p in bl.PRESETS)
    and all(bl.normalize_url(p.get("url")) == p.get("url") for p in bl.PRESETS),
)

# ------------------------------------------------------- firewall integration
cfg = {
    "wan_if": "wan0",
    "lan_if": "lan0",
    "lan_net": "192.168.56.0/24",
    "gui_port": 8443,
    "wg_net": "10.10.0.0/24",
    "wg_port": 51820,
    "ipsec_pool": "10.20.0.0/24",
}
fw = rules.render_firewall(cfg, [], [], None, [], [], {}, blocklists=state)
check(
    "firewall renders blocklist sets and automatic drop rules",
    "set bl_ipv4 {" in fw
    and "set bl_ipv6 {" in fw
    and "elements = {" in fw
    and "1.2.3.0/24" in fw
    and 'ip saddr @bl_ipv4 drop comment "blocklist ipv4"' in fw
    and 'ip daddr @bl_ipv4 drop comment "blocklist ipv4"' in fw
    and 'ip6 saddr @bl_ipv6 drop comment "blocklist ipv6"' in fw
    and 'ip6 daddr @bl_ipv6 drop comment "blocklist ipv6"' in fw,
)
fw_off = rules.render_firewall(cfg, [], [], None, [], [], {})
check("firewall without blocklists has no bl_ sets/rules", "set bl_ipv4" not in fw_off and "@bl_ipv4" not in fw_off)
try:
    rules.render_firewall(cfg, [], [], None, [], [], {}, blocklists={"lists": "bad"})
except rules.RuleError:
    check("invalid blocklist state rejected by firewall renderer", True)
else:
    check("invalid blocklist state rejected by firewall renderer", False)

# ------------------------------------------------------- Suricata categories
default = sur.default_state()
check(
    "Suricata state v3 defaults with empty drop_categories",
    default["version"] == 3 and default["drop_categories"] == [],
    str(default),
)
try:
    sur.normalize_state(
        {"mode": "ips", "ids_interface": "wan0", "drop_categories": ["ET MALWARE", "ET MALWARE"]},
        ["wan0"],
    )
except sur.SuricataError:
    check("duplicate drop category rejected", True)
else:
    check("duplicate drop category rejected", False)
st = sur.normalize_state(
    {"mode": "ips", "ids_interface": "wan0", "drop_categories": ["ET MALWARE", "ET CNC"]},
    ["wan0"],
)
check(
    "drop categories normalize sorted",
    st["drop_categories"] == ["ET CNC", "ET MALWARE"],
    str(st),
)
try:
    sur.normalize_state({"drop_categories": ['ET "BAD"']}, ["wan0"])
except sur.SuricataError:
    check("invalid drop category rejected", True)
else:
    check("invalid drop category rejected", False)

base_text = """alert tcp any any -> any any (msg:"ET MALWARE Test One"; sid:1; rev:1;)
alert tcp any any -> any any (msg:"ET POLICY Test"; sid:2; rev:1;)
alert tcp any any -> any any (msg:"GPL SNMP Test"; sid:3; rev:1;)
drop tcp any any -> any any (msg:"SURICATA STREAM Existing"; sid:4; rev:1;)
"""
cats = sur.list_base_categories(base_text)
by_name = {c["name"]: c for c in cats}
check(
    "base rule categories count rules and existing drops",
    by_name.get("ET MALWARE", {}).get("count") == 1
    and by_name.get("ET POLICY", {}).get("count") == 1
    and by_name.get("GPL SNMP", {}).get("count") == 1
    and by_name.get("SURICATA STREAM", {}).get("dropped") == 1,
    str(cats),
)
check(
    "category hints mark recommended and caution categories",
    sur.category_hint("ET MALWARE") == "recommended"
    and sur.category_hint("ET POLICY") == "caution"
    and sur.category_hint("ET WEB_SPECIFIC_APPS") == "caution"
    and sur.category_hint("SURICATA STREAM") == "caution"
    and sur.category_hint("ET CUSTOM_NEW") == "",
)
check(
    "categories_still_alert detects alert rules in selected category",
    sur.categories_still_alert(base_text, {"ET MALWARE"}) == ["ET MALWARE"]
    and sur.categories_still_alert(base_text, {"SURICATA STREAM"}) == [],
)
noalert_text = base_text + (
    'alert tcp any any -> any any (msg:"ET EXPLOIT Helper noalert"; '
    "flowbits:noalert; sid:5; rev:1;)\n"
    'alert tcp any any -> any any (msg:"ET EXPLOIT_KIT Helper noalert"; '
    "noalert; sid:6; rev:1;)\n"
)
check(
    "categories_still_alert ignores noalert/flowbits:noalert rules",
    sur.categories_still_alert(noalert_text, {"ET EXPLOIT", "ET EXPLOIT_KIT"}) == []
    and sur.categories_still_alert(noalert_text, {"ET MALWARE"}) == ["ET MALWARE"],
    str(sur.categories_still_alert(noalert_text, {"ET EXPLOIT", "ET EXPLOIT_KIT"})),
)
drop_text = sur.render_drop_conf(st)
check(
    "drop.conf renders category filters and roundtrips categories",
    "# Kategorie: ET CNC" in drop_text
    and "# Kategorie: ET MALWARE" in drop_text
    and 're:msg:"ET\\ MALWARE(?:\\s|")' in drop_text
    and sur.parse_drop_conf_categories(drop_text) == {"ET CNC", "ET MALWARE"},
    drop_text,
)
empty_drop = sur.render_drop_conf(sur.default_state())
check(
    "empty drop.conf has no filters",
    "keine Drop-Kategorien" in empty_drop and "re:" not in empty_drop,
)

# ------------------------------------------------------------- migrations/files
check("schema version >= 22 with migration v22", migrations.CURRENT_SCHEMA >= 22 and hasattr(migrations, "_migrate_v22"))
with tempfile.TemporaryDirectory(prefix="scutarius-p40-mig-") as tmp:
    state_dir = Path(tmp)
    (state_dir / "schema.json").write_text(json.dumps({"version": 21}), encoding="utf-8")
    (state_dir / "suricata.json").write_text(
        json.dumps({"version": 2, "mode": "ips", "ids_interface": "wan0", "rules": [], "disabled_sids": []}),
        encoding="utf-8",
    )
    version = migrations.ensure_current(state_dir)
    migrated_sur = json.loads((state_dir / "suricata.json").read_text(encoding="utf-8"))
    migrated_bl = json.loads((state_dir / "blocklists.json").read_text(encoding="utf-8"))
    check(
        "migration v22 seeds blocklists.json and upgrades suricata.json v3",
        version == migrations.CURRENT_SCHEMA
        and migrated_sur["version"] == 3
        and migrated_sur["drop_categories"] == []
        and migrated_bl == bl.default_state(),
        f"{migrated_sur} {migrated_bl}",
    )

# ------------------------------------------------------------- static wiring
root_text = (repo / "webgui" / "app" / "roothelper.py").read_text(encoding="utf-8")
main_text = (repo / "webgui" / "app" / "main.py").read_text(encoding="utf-8")
cfgbackup_text = (repo / "webgui" / "app" / "configbackup.py").read_text(encoding="utf-8")
install_text = (repo / "provision" / "install.sh").read_text(encoding="utf-8")
wizard_text = (repo / "provision" / "console_wizard.sh").read_text(encoding="utf-8")
base_html = (repo / "webgui" / "app" / "templates" / "base.html").read_text(encoding="utf-8")
ids_html = (repo / "webgui" / "app" / "templates" / "ids.html").read_text(encoding="utf-8")
bl_html = (repo / "webgui" / "app" / "templates" / "blocklists.html").read_text(encoding="utf-8")
app_js = (repo / "webgui" / "app" / "static" / "app.js").read_text(encoding="utf-8")

check(
    "root helper wires blocklist update, firewall state and suricata categories",
    "BLOCKLISTS_FILE = STATE / \"blocklists.json\"" in root_text
    and "def blocklist_update() -> dict:" in root_text
    and "blocklists=blocklists_state" in root_text
    and 'elif action == "blocklist-update":' in root_text
    and "def suricata_categories() -> dict:" in root_text
    and 'elif action == "suricata-categories":' in root_text
    and "SURICATA_DROP_CONF = Path(surmod.DROP_CONF_FILE)" in root_text
    and '"--drop-conf"' in root_text
    and "surmod.categories_still_alert" in root_text,
)
check(
    "web app exposes blocklist CRUD/update and IDS category routes",
    '@app.get("/blocklists", response_class=HTMLResponse)' in main_text
    and '@app.post("/blocklists/add")' in main_text
    and '@app.post("/blocklists/toggle")' in main_text
    and '@app.post("/blocklists/delete")' in main_text
    and '@app.post("/blocklists/update")' in main_text
    and '@app.post("/ids/categories")' in main_text
    and "candidate[\"drop_categories\"] = selected" in main_text
    and "json_call(\"suricata-categories\", timeout=30)" in main_text
    and "run_in_threadpool(json_call, \"blocklist-update\", timeout=600)" in main_text,
)
check(
    "sidebar/templates include blocklists and rule category management",
    'href="/blocklists"' in base_html
    and "IP-Blocklisten" in bl_html
    and 'action="/blocklists/add"' in bl_html
    and 'action="/blocklists/update"' in bl_html
    and "data-blocklist-preset" in bl_html
    and "data-blocklist-preset" in app_js
    and 'data-ids-tab="categories"' in ids_html
    and 'data-ids-panel="categories"' in ids_html
    and 'action="/ids/categories"' in ids_html
    and 'name="drop_categories"' in ids_html,
)
check(
    "blocklist and IDS templates are section/form/div balanced",
    bl_html.count("<section") == bl_html.count("</section>")
    and bl_html.count("<form") == bl_html.count("</form>")
    and bl_html.count("<div") == bl_html.count("</div>")
    and ids_html.count("<section") == ids_html.count("</section>")
    and ids_html.count("<form") == ids_html.count("</form>")
    and ids_html.count("<div") == ids_html.count("</div>"),
)
check(
    "provisioning/configbackup include blocklists, drop.conf and update timer",
    "write_if_missing(\"blocklists.json\"" in install_text
    and "scutarius-blocklists.service" in install_text
    and "scutarius-blocklists.timer" in install_text
    and "suricata.DROP_CONF_FILE" in install_text
    and "scutarius-blocklists.service" in wizard_text
    and '"blocklists.json",' in cfgbackup_text
    and '"suricata/drop.conf"' in cfgbackup_text
    and (repo / "provision" / "systemd" / "scutarius-blocklists.service").is_file()
    and (repo / "provision" / "systemd" / "scutarius-blocklists.timer").is_file(),
)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 40 unit tests passed.")
