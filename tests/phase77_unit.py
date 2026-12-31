"""Phase 77 unit tests: source/destination zone matching for firewall filter rules."""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import config  # noqa: E402
import i18n  # noqa: E402
import i18n_catalog  # noqa: E402
import rules  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


CFG = {
    "wan_if": "wan0",
    "lan_if": "lan0",
    "lan_net": "192.168.56.0/24",
    "wg_net": "10.10.0.0/24",
    "wg_port": 51820,
    "ipsec_pool": "10.20.0.0/24",
    "wg_interfaces": [],
}
ZONES = {
    "adopted": True,
    "zones": {
        "wan": {"label": "WAN", "management": False, "outbound": False},
        "lan": {"label": "LAN", "management": True, "outbound": True},
        "dmz": {"label": "DMZ", "management": False, "outbound": True},
        "iot": {"label": "IoT", "management": False, "outbound": True},
        "empty": {"label": "Leer", "management": False, "outbound": False},
    },
    "interfaces": [
        {"name": "wan0", "zone": "wan", "kind": "physical"},
        {"name": "lan0", "zone": "lan", "kind": "physical"},
        {"name": "lan1", "zone": "lan", "kind": "physical"},
        {"name": "br0", "zone": "lan", "kind": "bridge", "members": ["lan1"]},
        {"name": "dmz0", "zone": "dmz", "kind": "physical"},
        {"name": "iot0", "zone": "iot", "kind": "physical"},
        {"name": "bond0", "zone": "dmz", "kind": "bond", "slaves": ["dmz1"]},
        {"name": "dmz1", "zone": "dmz", "kind": "physical"},
    ],
    "vrrp": [],
}

# ------------------------------------------------------------ zone mapping
zmap = rules.zone_interface_map(ZONES)
check(
    "Zone map includes L3 interfaces and excludes bridge/bond slaves",
    zmap["wan"] == ["wan0"]
    and zmap["lan"] == ["br0", "lan0"]
    and zmap["dmz"] == ["bond0", "dmz0"]
    and zmap["iot"] == ["iot0"]
    and zmap["empty"] == []
    and "lan1" not in zmap["lan"]
    and "dmz1" not in zmap["dmz"],
    str(zmap),
)
check(
    "Zone map handles missing or non-adopted state safely",
    rules.zone_interface_map(None) == {}
    and rules.zone_interface_map({}) == {},
)

# ------------------------------------------------------- normalization
rule = rules.normalize_filter_rule(
    {
        "chain": "forward",
        "action": "accept",
        "family": "ipv4",
        "source_zone": "lan",
        "dest_zone": "dmz",
        "proto": "tcp",
        "dport": "443",
        "desc": "LAN to DMZ HTTPS",
    },
    [],
    {},
    zone_ifaces=zmap,
)
check(
    "Filter rule accepts source and destination zones",
    rule["source_zone"] == "lan"
    and rule["dest_zone"] == "dmz"
    and rule["iif"] == ""
    and rule["oif"] == ""
    and rule["family"] == "ipv4",
    str(rule),
)
alias_rule = rules.normalize_filter_rule(
    {"chain": "forward", "action": "drop", "src_zone": "IOT", "dst_zone": "WAN"},
    [],
    {},
    zone_ifaces=zmap,
)
check(
    "Filter rule accepts src_zone/dst_zone aliases and normalizes case",
    alias_rule["source_zone"] == "iot" and alias_rule["dest_zone"] == "wan",
    str(alias_rule),
)
for label, bad, fragment in (
    (
        "unknown source zone",
        {"chain": "forward", "action": "accept", "source_zone": "nope"},
        "existiert nicht",
    ),
    (
        "unknown destination zone",
        {"chain": "forward", "action": "accept", "dest_zone": "nope"},
        "existiert nicht",
    ),
    (
        "empty source zone",
        {"chain": "forward", "action": "accept", "source_zone": "empty"},
        "keine Interfaces",
    ),
    (
        "empty destination zone",
        {"chain": "forward", "action": "accept", "dest_zone": "empty"},
        "keine Interfaces",
    ),
    (
        "zone and ingress interface conflict",
        {"chain": "forward", "action": "accept", "source_zone": "lan", "iif": "lan0"},
        "nicht beides",
    ),
    (
        "zone and egress interface conflict",
        {"chain": "forward", "action": "accept", "dest_zone": "wan", "oif": "wan0"},
        "nicht beides",
    ),
    (
        "invalid zone syntax",
        {"chain": "forward", "action": "accept", "source_zone": "LAN!"},
        "Ungueltige Quell-Zone",
    ),
):
    try:
        rules.normalize_filter_rule(bad, [], {}, zone_ifaces=zmap)
    except rules.RuleError as exc:
        check(f"Filter rule rejects {label}", fragment in str(exc), str(exc))
    else:
        check(f"Filter rule rejects {label}", False, "kein RuleError")

# ------------------------------------------------------------- rendering
multi_line = rules._filter_line(rule, {}, zmap)
single_rule = rules.normalize_filter_rule(
    {
        "chain": "forward",
        "action": "accept",
        "family": "ipv4",
        "source_zone": "iot",
        "dest_zone": "wan",
        "proto": "tcp",
        "dport": "443",
    },
    [],
    {},
    zone_ifaces=zmap,
)
check(
    "Zone conditions render as iifname/oifname interface sets",
    'iifname { "br0", "lan0" } oifname { "bond0", "dmz0" } tcp dport 443 accept' in multi_line
    and 'iifname "iot0" oifname "wan0" tcp dport 443 accept'
    in rules._filter_line(single_rule, {}, zmap),
    multi_line,
)
try:
    rules.render_filter_rules(
        [rules.normalize_filter_rule(rule, [], {}, zone_ifaces=zmap)],
        [],
        {},
        zone_ifaces={"lan": [], "dmz": []},
    )
except rules.RuleError as exc:
    check("Missing/empty zone at render time is rejected, never matches all", "keine Interfaces" in str(exc), str(exc))
else:
    check("Missing/empty zone at render time is rejected, never matches all", False)

firewall_text = rules.render_firewall(CFG, [], [], ZONES, [rule], [], {})
check(
    "Zone rule is rendered into the adopted zone firewall forward chain",
    'meta nfproto ipv4 iifname { "br0", "lan0" } oifname { "bond0", "dmz0" } tcp dport 443 accept comment "LAN to DMZ HTTPS"'
    in firewall_text,
    firewall_text[:1200],
)
# Default/legacy rules without zone fields remain byte-identical
plain_rule = rules.normalize_filter_rule(
    {"chain": "forward", "action": "accept", "iif": "lan0", "oif": "wan0", "dport": "443", "proto": "tcp"},
    [],
    {},
    zone_ifaces=zmap,
)
check(
    "Rules without zone fields still render explicit iif/oif unchanged",
    rules._filter_line(plain_rule, {}, zmap)
    == 'meta nfproto ipv4 iifname "lan0" oifname "wan0" tcp dport 443 accept',
    rules._filter_line(plain_rule, {}, zmap),
)

# ---------------------------------------------------------------- wiring
main_py = (APP / "main.py").read_text(encoding="utf-8")
template = (APP / "templates" / "firewall.html").read_text(encoding="utf-8")
app_js = (APP / "static" / "app.js").read_text(encoding="utf-8")
check(
    "Firewall page offers zone choices and passes them to the template",
    "def firewall_zone_ifaces() -> dict[str, list[str]]:" in main_py
    and "def firewall_zone_options() -> list[dict]:" in main_py
    and "zone_options=zone_options" in main_py
    and "zone_labels={entry[\"id\"]: entry[\"label\"] for entry in zone_options}" in main_py
    and 'name="source_zone"' in template
    and 'name="dest_zone"' in template
    and "Quell-Zone (optional, statt Eingangsinterface)" in template
    and "Ziel-Zone (optional, statt Ausgangsinterface)" in template
    and "zone_options" in template
    and "zone_labels.get(r.source_zone" in template
    and "zone_labels.get(r.dest_zone" in template,
)
check(
    "Filter add/update form parsing and validation include zone fields",
    '"source_zone": str(form.get("source_zone", "")).strip()' in main_py
    and '"dest_zone": str(form.get("dest_zone", "")).strip()' in main_py
    and main_py.count("zone_ifaces=zone_ifaces") >= 2
    and "fwrules.normalize_filter_rule(\n            candidate, chains, lists_index, zone_ifaces=zone_ifaces\n        )" in main_py,
)
check(
    "Rule renderer resolves zones dynamically from interface state",
    "zone_ifaces = dict(zone_interface_map(state))" in (APP / "rules.py").read_text(encoding="utf-8")
    and "def zone_interface_map(state: object) -> dict[str, list[str]]:" in (APP / "rules.py").read_text(encoding="utf-8")
    and "Zonen werden auf die Interfaces der Zone abgebildet" in template
    and 'form[action="/firewall/filter/add"]' in app_js
    and "iface.disabled = !!zone.value" in app_js,
)
check(
    "Changed firewall template keeps balanced HTML/Jinja blocks",
    template.count("<div") == template.count("</div>")
    and template.count("<section") == template.count("</section>")
    and template.count("<form") == template.count("</form>")
    and template.count("{% if") == template.count("{% endif %}")
    and template.count("{% for") == template.count("{% endfor %}"),
)
missing_i18n = [
    (tp.name, key)
    for tp in (APP / "templates").glob("*.html")
    for key in i18n.extract_template_keys(tp.read_text(encoding="utf-8"))
    if key and key not in i18n_catalog.TEXT_EN
]
check(
    "Zone rule strings are translated to English",
    not missing_i18n
    and i18n_catalog.TEXT_EN.get("Quell-Zone (optional, statt Eingangsinterface)")
    == "Source zone (optional, instead of ingress interface)"
    and i18n_catalog.TEXT_EN.get("Ziel-Zone (optional, statt Ausgangsinterface)")
    == "Destination zone (optional, instead of egress interface)"
    and i18n.translate_runtime("Quell-Zone 'iot' hat keine Interfaces", "en")
    == "Source zone 'iot' has no interfaces"
    and i18n.translate_runtime(
        "Quelle: entweder Quell-Zone oder Eingangsinterface angeben, nicht beides", "en"
    )
    == "Source: specify either source zone or ingress interface, not both",
    str(missing_i18n[:5]),
)

check("product version is 0.8.55", config.PRODUCT_VERSION == "0.8.55", config.PRODUCT_VERSION)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 77 unit tests passed.")
