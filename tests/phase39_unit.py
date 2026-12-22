"""Phase 39 unit tests: IDS alerts tab/filter, friendly interface labels, installer --update."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))
import suricata as sur  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


# --------------------------------------------------------- EVE alert helpers
def eve(event_type: str, **fields) -> str:
    return json.dumps({"event_type": event_type, **fields}, ensure_ascii=False)


alerts_text = "\n".join(
    [
        eve("stats", stats={"pkts": 10}),
        eve(
            "alert",
            timestamp="2026-12-21T10:00:00+0100",
            src_ip="192.168.56.20",
            src_port=51000,
            dest_ip="1.1.1.1",
            dest_port=443,
            proto="TCP",
            alert={
                "action": "blocked",
                "gid": 1,
                "signature_id": 1000001,
                "rev": 3,
                "signature": "TEST BLOCK",
                "severity": 2,
            },
        ),
        eve(
            "alert",
            timestamp="2026-12-21T10:00:05+0100",
            in_iface="br0",
            src_ip="203.0.113.5",
            src_port=40000,
            dest_ip="192.168.88.20",
            dest_port=80,
            proto="TCP",
            alert={
                "action": "allowed",
                "gid": 1,
                "signature_id": 2260000,
                "rev": 1,
                "signature": "TEST ALLOW",
                "severity": 3,
            },
        ),
        "broken json",
    ]
)
alerts = sur.parse_eve_alerts(alerts_text, limit=10)
check(
    "parse_eve_alerts returns newest alert first with SID/rev/action/src/dst",
    len(alerts) == 2
    and alerts[0]["signature"] == "TEST ALLOW"
    and alerts[0]["sid"] == 2260000
    and alerts[0]["rev"] == 1
    and alerts[0]["action"] == "allowed"
    and alerts[0]["in_iface"] == "br0"
    and alerts[0]["src_ip"] == "203.0.113.5"
    and alerts[0]["dst_ip"] == "192.168.88.20"
    and alerts[1]["signature"] == "TEST BLOCK"
    and alerts[1]["sid"] == 1000001
    and alerts[1]["src"] == "192.168.56.20:51000"
    and alerts[1]["in_iface"] == "",
)
check(
    "parse_eve_alerts respects limit and handles empty input",
    len(sur.parse_eve_alerts(alerts_text, limit=1)) == 1
    and sur.parse_eve_alerts("") == [],
)

interfaces = [
    {"name": "lan0", "zone": "lan", "addresses": ["192.168.56.10/24"]},
    {"name": "br0", "zone": "dmz", "addresses": ["192.168.88.1/24", "fd00:88::1/64"]},
    {"name": "wan0", "zone": "wan", "addresses": ["203.0.113.2/24"]},
]
resolved = sur.resolve_alert_interfaces(alerts, interfaces)
check(
    "resolve_alert_interfaces keeps EVE in_iface and derives missing from subnets",
    resolved[0]["in_iface"] == "br0"
    and resolved[0]["iface_source"] == "event"
    and resolved[1]["in_iface"] == "lan0"
    and resolved[1]["iface_source"] == "subnet-src",
)
dst_only = sur.resolve_alert_interfaces(
    [
        {
            "src_ip": "198.51.100.1",
            "dst_ip": "192.168.88.55",
            "src": "198.51.100.1:1234",
            "dst": "192.168.88.55:80",
            "in_iface": "",
        }
    ],
    interfaces,
)
check(
    "interface fallback uses destination subnet when source is external",
    dst_only[0]["in_iface"] == "br0" and dst_only[0]["iface_source"] == "subnet-dst",
)

check(
    "filter_alerts filters action, source (exact/CIDR/text) and destination",
    [a["signature"] for a in sur.filter_alerts(alerts, action="blocked")] == ["TEST BLOCK"]
    and [a["signature"] for a in sur.filter_alerts(alerts, action="allowed")] == ["TEST ALLOW"]
    and [a["signature"] for a in sur.filter_alerts(alerts, src="192.168.56.0/24")] == ["TEST BLOCK"]
    and [a["signature"] for a in sur.filter_alerts(alerts, src="203.0.113.5")] == ["TEST ALLOW"]
    and [a["signature"] for a in sur.filter_alerts(alerts, dst="192.168.88.")] == ["TEST ALLOW"]
    and sur.filter_alerts(alerts, action="blocked", dst="192.168.88.20") == []
    and len(sur.filter_alerts(alerts)) == 2,
)

# --------------------------------------------------------------- root helper
root_text = (repo / "webgui" / "app" / "roothelper.py").read_text(encoding="utf-8")
main_text = (repo / "webgui" / "app" / "main.py").read_text(encoding="utf-8")
check(
    "root helper parses EVE alerts via shared tail reader and resolves interface",
    'raw_events = _eve_tail_events(limit, event_type="alert", skip_stats=True)' in root_text
    and "surmod.eve_alert_record(event)" in root_text
    and "return surmod.resolve_alert_interfaces(events, _eve_interfaces())" in root_text,
)
check(
    "IDS view fetches 500 alerts, filters by action/source/destination and maps choices",
    'json_call("suricata-alerts", "500", timeout=30)' in main_text
    and "surmod.filter_alerts(all_alerts, alert_action, alert_src, alert_dst)" in main_text
    and 'request.query_params.get("alert_action", "")' in main_text
    and 'request.query_params.get("alert_src", "")' in main_text
    and 'request.query_params.get("alert_dst", "")' in main_text
    and "iface_options = interface_choices(interfaces)" in main_text,
)

# ---------------------------------------------------------------- IDS template
ids = (repo / "webgui" / "app" / "templates" / "ids.html").read_text(encoding="utf-8")
check(
    "IDS page has separate tabs for status, rules, categories, SIDs and alerts",
    "data-ids-tabs" in ids
    and [m.group(1) for m in re.finditer(r'data-ids-tab="([^"]+)"', ids)]
    == ["status", "rules", "categories", "sids", "alerts", "eve"]
    and [m.group(1) for m in re.finditer(r'data-ids-panel="([^"]+)"', ids)]
    == ["status", "rules", "categories", "sids", "alerts", "eve"],
)
check(
    "IDS alerts tab has action/source/destination filter form and SID column",
    '<h2>Letzte Alerts</h2>' in ids
    and 'name="alert_action"' in ids
    and 'name="alert_src"' in ids
    and 'name="alert_dst"' in ids
    and '<th>SID</th>' in ids
    and 'a.sid' in ids
    and 'a.src_ip' in ids
    and 'a.dst_ip' in ids,
)
check(
    "IDS alerts explain and display derived interface names",
    "interface_labels.get(iface_name, iface_name)" in ids
    and "iface_source in ('subnet-src', 'subnet-dst')" in ids
    and "Kein in_iface im EVE-Event" in ids
    and "{% for opt in interface_options %}" in ids,
)
check(
    "IDS template is section/form/div balanced",
    ids.count("<section") == ids.count("</section>")
    and ids.count("<form") == ids.count("</form>")
    and ids.count("<div") == ids.count("</div>"),
)
app_js = (repo / "webgui" / "app" / "static" / "app.js").read_text(encoding="utf-8")
check(
    "app.js switches IDS tabs",
    'querySelector("[data-ids-tabs]")' in app_js
    and "data-ids-tab" in app_js
    and "data-ids-panel" in app_js,
)

# -------------------------------------------------- interface labels/choices
interfaces_py = (repo / "webgui" / "app" / "interfaces.py").read_text(encoding="utf-8")
firewall_html = (repo / "webgui" / "app" / "templates" / "firewall.html").read_text(encoding="utf-8")
interfaces_html = (repo / "webgui" / "app" / "templates" / "interfaces.html").read_text(encoding="utf-8")
check(
    "interface state supports optional display label with validation",
    "def _valid_iface_label(value: Any) -> str:" in interfaces_py
    and '"label": _valid_iface_label(raw.get("label"))' in interfaces_py
    and "Anzeigename darf hoechstens 32 Zeichen lang sein" in interfaces_py
    and '"label": str(form.get("label", "")).strip()' in main_text,
)
check(
    "interface editor exposes label field and list shows alias + real name",
    'name="label" value="{{ edit.label or \'\' }}" maxlength="32"' in interfaces_html
    and "<strong>{{ i.label or i.name }}</strong>" in interfaces_html,
)
check(
    "interface choices include alias, zone and kind",
    "def interface_choice(name: str, catalog: dict[str, dict] | None = None) -> dict:" in main_text
    and 'INTERFACE_KIND_LABELS = {' in main_text
    and 'if zone_label and primary.casefold() != zone_label.casefold():' in main_text
    and "interface_options=iface_options" in main_text
    and "interface_labels={entry[\"name\"]: entry[\"label\"] for entry in iface_options}" in main_text,
)
check(
    "firewall interface selects show speaking name and zone/kind",
    firewall_html.count("{% for opt in interface_options %}") == 4
    and "{{ opt.display }}" in firewall_html
    and 'value="{{ opt.name }}"' in firewall_html
    and 'interface_labels.get(r.iif, r.iif)' in firewall_html
    and 'interface_labels.get(r.oif, r.oif)' in firewall_html,
)

# ----------------------------------------------------------- installer --update
install_text = (repo / "provision" / "install.sh").read_text(encoding="utf-8")
wizard_text = (repo / "provision" / "console_wizard.sh").read_text(encoding="utf-8")
check(
    "installer documents and parses --update",
    "--update" in install_text
    and "--update) UPDATE_MODE=1 ;;" in install_text
    and "UPDATE_MODE=0" in install_text
    and "UPDATE_MODE" in install_text,
)
check(
    "update mode detects existing installation from config/users and loads settings",
    "/etc/scutarius/config.json" in install_text
    and "/etc/scutarius/users.json" in install_text
    and "Keine bestehende Scutarius-Installation gefunden" in install_text
    and "load_existing_config" in install_text
    and "load_existing_config()" in wizard_text
    and "wiz_print_update_summary" in wizard_text
    and "INTERACTIVE_MODE=0" in install_text,
)
check(
    "update mode preserves venv/config and skips bootstrap network setup",
    "$UPDATE_MODE -eq 1 && -x /opt/scutarius/venv/bin/pip" in install_text
    and "bestehende venv beibehalten" in install_text
    and 'if [[ $UPDATE_MODE -eq 0 && "$BOOTSTRAP_NETPLAN" -eq 1 ]]; then' in install_text
    and "if [[ $UPDATE_MODE -eq 0 ]]; then" in install_text
    and "wait_apt_lock() {" in install_text
    and "wait_apt_lock 180" in install_text
    and "Update erfolgreich" in install_text,
)
check(
    "README and wiki document --update",
    "--update" in (repo / "README.md").read_text(encoding="utf-8")
    and "--update" in (repo / "README.en.md").read_text(encoding="utf-8")
    and "--update" in (repo / "wiki" / "Installation-DE.md").read_text(encoding="utf-8")
    and "--update" in (repo / "wiki" / "Installation-EN.md").read_text(encoding="utf-8")
    and "Vor-Installations-Backup" not in (repo / "README.md").read_text(encoding="utf-8"),
)
check(
    "existing wizard/fresh install behavior remains documented in help",
    all(token in install_text for token in ("--interactive", "--non-interactive", "--dry-run", "--backup-only", "--update")),
)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 39 unit tests passed.")
