"""Phase 66 unit tests: dashboard/VPN logs, interfaces, firewall tabs, DNS filter, QoS, syslog."""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import config  # noqa: E402
import diagnostics  # noqa: E402
import dnsfilter as dnsf  # noqa: E402
import monitoring as mon  # noqa: E402
import vpnlog  # noqa: E402
import wireguard as wgmod  # noqa: E402

failures: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


templates = {p.name: p.read_text(encoding="utf-8") for p in (APP / "templates").glob("*.html")}
main_py = (APP / "main.py").read_text(encoding="utf-8")
root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
ui_js = (APP / "static" / "ui.js").read_text(encoding="utf-8")
app_js = (APP / "static" / "app.js").read_text(encoding="utf-8")
install_sh = (REPO / "provision" / "install.sh").read_text(encoding="utf-8")
verify_sh = (REPO / "provision" / "verify.sh").read_text(encoding="utf-8")

# ---------------------------------------------------------------- vpnlog
state = vpnlog.default_state()
wg_sample = [
    {
        "interface": "wg0",
        "pubkey": "PK1",
        "peer": "Alice",
        "peer_id": "p1",
        "vpn_ip": "10.10.0.2/32",
        "endpoint": "198.51.100.7:51820",
        "handshake": 1000,
    }
]
check(
    "vpnlog records WireGuard connect from handshake",
    vpnlog.record_wireguard_snapshot(state, wg_sample, now=1100) is True
    and len(state["wireguard"]["active"]) == 1
    and len(state["wireguard"]["events"]) == 1
    and state["wireguard"]["events"][0]["type"] == "connect"
    and state["wireguard"]["events"][0]["time"] == 1000
    and state["wireguard"]["events"][0]["remote_ip"] == "198.51.100.7"
    and state["wireguard"]["events"][0]["vpn_ip"] == "10.10.0.2/32",
    str(state),
)
check(
    "vpnlog WireGuard sample idempotent",
    vpnlog.record_wireguard_snapshot(state, wg_sample, now=1150) is False
    and len(state["wireguard"]["events"]) == 1,
)
check(
    "vpnlog WireGuard closes stale session with duration",
    vpnlog.record_wireguard_snapshot(state, [], now=1300) is True
    and not state["wireguard"]["active"]
    and state["wireguard"]["events"][-1]["type"] == "disconnect"
    and state["wireguard"]["events"][-1]["time"] == 1180
    and state["wireguard"]["events"][-1]["duration_s"] == 180,
    str(state["wireguard"]),
)
state2 = vpnlog.default_state()
vpnlog.record_wireguard_snapshot(
    state2,
    [{**wg_sample[0], "interface": "wg1", "endpoint": "[2001:db8::5]:51820"}],
    now=1100,
    only_interface="wg1",
)
check(
    "vpnlog parses IPv6 endpoints",
    vpnlog.endpoint_ip("[2001:db8::5]:51820") == "2001:db8::5"
    and state2["wireguard"]["events"][0]["remote_ip"] == "2001:db8::5",
)
oc_sessions = [
    {
        "id": "s1",
        "user": "alice",
        "group": "g1",
        "group_label": "ABC",
        "remote_ip": "203.0.113.5",
        "vpn_ip": "10.30.0.2",
        "device": "AnyConnect",
        "raw_connected_at": 2000,
    }
]
oc_state = vpnlog.default_state()
check(
    "vpnlog records OpenConnect login with group and source",
    vpnlog.record_openconnect_snapshot(oc_state, oc_sessions, now=2100) is True
    and len(oc_state["openconnect"]["active"]) == 1
    and oc_state["openconnect"]["events"][0]["type"] == "connect"
    and oc_state["openconnect"]["events"][0]["user"] == "alice"
    and oc_state["openconnect"]["events"][0]["group_label"] == "ABC"
    and oc_state["openconnect"]["events"][0]["remote_ip"] == "203.0.113.5",
    str(oc_state),
)
check(
    "vpnlog OpenConnect unavailable sample keeps active sessions",
    vpnlog.record_openconnect_snapshot(oc_state, [], now=2200, available=False) is False
    and len(oc_state["openconnect"]["active"]) == 1,
)
check(
    "vpnlog OpenConnect logout computes duration",
    vpnlog.record_openconnect_snapshot(oc_state, [], now=2300) is True
    and not oc_state["openconnect"]["active"]
    and oc_state["openconnect"]["events"][-1]["type"] == "disconnect"
    and oc_state["openconnect"]["events"][-1]["duration_s"] == 300
    and oc_state["openconnect"]["events"][-1]["group_label"] == "ABC",
    str(oc_state["openconnect"]),
)
vpnlog.record_openconnect_snapshot(oc_state, oc_sessions, now=2500)
check(
    "vpnlog OpenConnect service stop closes active sessions",
    vpnlog.record_openconnect_snapshot(oc_state, [], now=2600, running=False) is True
    and not oc_state["openconnect"]["active"],
)
combined = vpnlog.recent_events(state, 5)
check(
    "vpnlog combines and sorts events newest first",
    len(combined) == 2 and combined[0]["time"] >= combined[1]["time"],
    str(combined),
)
check(
    "root helper exposes vpn-log-collect and systemd units exist",
    "def vpn_log_collect() -> dict:" in root_py
    and 'elif action == "vpn-log-collect":' in root_py
    and (REPO / "provision" / "systemd" / "scutarius-vpnlog.service").exists()
    and (REPO / "provision" / "systemd" / "scutarius-vpnlog.timer").exists()
    and "scutarius-vpnlog.timer" in install_sh
    and "scutarius-vpnlog.timer" in verify_sh,
)

# ------------------------------------------------------- dashboard / status
dashboard = templates["dashboard.html"]
check(
    "Dashboard shows one VPN services card with per-service counts and no duplicate",
    dashboard.count("VPN-Dienste</h2>") == 1
    and 'id="dash-vpn-services"' in dashboard
    and "OpenConnect</a> <span class=\"muted small\">Clients:" in dashboard
    and "WireGuard</a> <span class=\"muted small\">Peers:" in dashboard
    and "WireGuard-Peers:" not in dashboard
    and "Letzte VPN-Verbindungen" in dashboard
    and "vpn_events" in main_py
    and '"openconnect": {"clients": oc_clients}' in root_py
    and "vpn_events=vpnlogmod.recent_events(vpn_log, 6)" in main_py,
)
check(
    "Interface link state normalizes TUN/WireGuard UNKNOWN to up",
    "def link_state(name: str, operstate: object = \"unknown\") -> str:" in (APP / "interfaces.py").read_text(encoding="utf-8")
    and "ifaces.link_state(name, oper_raw)" in root_py
    and '"operstate": ifaces.link_state(name, operstate)' in root_py
    and '"operstate": ifaces.link_state(' in root_py
    and 'link_state(name, link.get("operstate", "unknown"))' in (APP / "interfaces.py").read_text(encoding="utf-8"),
)

# ------------------------------------------------------ conntrack / diagnose
flows = diagnostics.parse_conntrack(
    "ipv4 2 tcp 6 100 ESTABLISHED src=10.30.0.2 dst=192.168.56.10 sport=50000 dport=443 packets=2 bytes=200 src=192.168.56.10 dst=10.30.0.2 sport=443 dport=50000 [ASSURED] in=vpns0 out=lan0",
    40,
)
resolved = diagnostics.resolve_flow_interfaces(
    flows,
    [
        {"name": "vpns0", "addresses": ["10.30.0.0/24"]},
        {"name": "lan0", "addresses": ["192.168.56.10/24"]},
    ],
)
check(
    "Conntrack resolves vpns* flows and parses in/out interfaces",
    len(resolved) == 1
    and resolved[0]["iface"] == "vpns0 -> lan0"
    and resolved[0]["iface_src"] == "vpns0"
    and resolved[0]["iface_dst"] == "lan0",
    str(resolved),
)
check(
    "Torch/eve interface map includes live addresses and route networks",
    "for link in ifaces.inventory():" in root_py
    and 'run(["ip", "-j", flag, "route", "show"]' in root_py
    and "resolved = diagmod.resolve_flow_interfaces(flows, _eve_interfaces())" in root_py,
)

# ------------------------------------------------------------- interface UI
iface_html = templates["interfaces.html"]
check(
    "Interfaces tabs update header actions and zones are tabular",
    all(f'data-tab-action="{tab}"' in iface_html for tab in ("ifaces", "vrrp", "zones"))
    and "data-net-panel=\"zones\"" in iface_html
    and iface_html.count("zone-card") == 0
    and '<table class="table">' in iface_html
    and 'form="{{ form_id }}"' in iface_html
    and "DHCP-Server pro Interface: unter" in iface_html
    and "DNS-Server pro Interface: unter" in iface_html
    and "Eigene DNS-Einträge und DNS-Filter liegen unter" in iface_html,
)
check(
    "Tab controller syncs page actions and supports scoped roots",
    'document.querySelectorAll("[data-tab-action]").forEach' in ui_js
    and "el.hidden = el.getAttribute(\"data-tab-action\") !== name;" in ui_js
    and "document.querySelectorAll(item.root)" in ui_js
    and "root.closest(item.scope)" in ui_js,
)

# -------------------------------------------------------------- firewall UI
firewall = templates["firewall.html"]
check(
    "Filter rule dialogs use thematic rule tabs",
    firewall.count('data-rule-tabs data-initial-tab="basic"') == 2
    and firewall.count('data-rule-panel="basic"') == 2
    and firewall.count('data-rule-panel="source-dest"') == 2
    and firewall.count('data-rule-panel="proto"') == 2
    and firewall.count('data-rule-panel="advanced"') == 2
    and 'id="filter-add-hoplimit"' in firewall
    and 'id="filter-edit-hoplimit"' in firewall
    and 'data-sortable="filter"' in firewall
    and 'data-ds-table="fw-filter"' in firewall
    and "ui.dialog('filter-add'" in firewall
    and "ui.dialog('edit-rule'" in firewall
    and 'scope: "form"' in app_js,
)
check(
    "Routing puts static kernel routes first and routes default tab accordingly",
    templates["routing.html"].index('data-fw-tab="kernel"')
    < templates["routing.html"].index('data-fw-tab="bgp"')
    and "Statische Kernel-Routen" in templates["routing.html"]
    and 'tab = request.query_params.get("tab", "kernel")' in main_py,
)

# --------------------------------------------------------------- scripts UI
scripts = templates["scripts.html"]
check(
    "Scripts & Cron split into scripts, jobs and execution log tabs",
    'data-fw-tab="scripts"' in scripts
    and 'data-fw-tab="jobs"' in scripts
    and 'data-fw-tab="log"' in scripts
    and scripts.count('data-fw-panel="scripts"') == 1
    and scripts.count('data-fw-panel="jobs"') == 1
    and scripts.count('data-fw-panel="log"') == 1
    and 'if active_tab not in ("scripts", "jobs", "log"):' in main_py,
)

# ------------------------------------------------------- VPN UIs and logs
wg_html = templates["wireguard.html"]
oc_html = templates["openconnect.html"]
check(
    "WireGuard has interfaces, peers and connection log tabs",
    all(f'data-fw-tab="{tab}"' in wg_html for tab in ("interfaces", "peers", "log"))
    and wg_html.count('data-fw-panel="interfaces"') == 1
    and wg_html.count('data-fw-panel="peers"') == 1
    and wg_html.count('data-fw-panel="log"') == 1
    and 'data-ds-table="wg-log"' in wg_html
    and "wg_events" in wg_html
    and 'wg_events=vpnlogmod.wireguard_events(vpn_log)' in main_py
    and "if active_tab not in (\"interfaces\", \"peers\", \"log\"):" in main_py,
)
check(
    "OpenConnect has connection log tab and tab filtering in main",
    'data-oc-tab="log"' in oc_html
    and oc_html.count('data-oc-panel="log"') == 1
    and 'data-ds-table="oc-log"' in oc_html
    and "vpn_log = vpn_log_load()" in main_py
    and '"server", "groups", "users", "sessions", "log", "ldap", "radius", "totp"' in main_py,
)

# ------------------------------------------------------------- DNS filter
check(
    "DNS filter source size/domain limits are removed",
    dnsf.MAX_SOURCE_DOMAINS is None
    and dnsf.MAX_TOTAL_DOMAINS is None
    and dnsf.MAX_BLOCKLIST_BYTES is None
    and "Liste zu gross" not in root_py
    and "for raw_line in resp" in root_py
    and "ohne Größen- oder Domainlimit" in templates["dnsfilter_panel.html"]
    and "local=/domain/" in templates["dnsfilter_panel.html"],
)
parsed_hagezi_like = dnsf.parse_blocklist(
    "# header\nlocal=/ads.example.com/\naddress=/tracker.example.org/0.0.0.0\naddress=/.wild.example.net/::\n||adblock.example.com^\n"
)
check(
    "DNS filter parser supports dnsmasq lists and existing formats",
    parsed_hagezi_like["domains"]
    == ["adblock.example.com", "ads.example.com", "tracker.example.org", "wild.example.net"],
    str(parsed_hagezi_like),
)

# ---------------------------------------------------------------------- QoS
qos_html = templates["qos.html"]
check(
    "QoS extends classes with protocol/ports and reports apply errors clearly",
    'name="match_proto"' in qos_html
    and 'name="match_sport"' in qos_html
    and 'name="match_dport"' in qos_html
    and "Proto / Ports" in qos_html
    and "MATCH_PROTOS" in (APP / "qos.py").read_text(encoding="utf-8")
    and "ist derzeit nicht vorhanden" in root_py
    and "scutarius-qos.service startete nicht" in root_py
    and 'since = time.strftime("%Y-%m-%d %H:%M:%S")' in root_py,
)

# --------------------------------------------------------------------- IPsec
s2s = templates["s2s_form.html"]
proposal_form = templates["ipsec_proposal_form.html"]
check(
    "S2S proposals use dropdowns with presets/custom proposals and reset profile",
    '<select name="proposals" data-s2s-field="proposals">' in s2s
    and '<select name="esp_proposals" data-s2s-field="esp_proposals">' in s2s
    and "ike_proposals|map(attribute='value')|list" in s2s
    and "esp_proposals|map(attribute='value')|list" in s2s
    and "Benutzerdefiniert:" in s2s
    and 'data-ipsec-proposal-preset' in proposal_form
    and 'if (select.value) select.value = "";' in app_js
    and "data-ipsec-proposal-builder" in app_js
    and "data-ipsec-builder-add" in app_js
    and "[data-ipsec-proposal-preset]" in app_js,
)

# ----------------------------------------------------------- syslog targets
system_html = templates["system.html"]
check(
    "System monitoring supports multiple syslog targets with per-target sources",
    'id="remote-syslog"' in system_html
    and 'data-ds-table="syslog-targets"' in system_html
    and "ui.dialog('syslog-add'" in system_html
    and "ui.drawer('syslog-edit'" in system_html
    and 'action="/system/monitoring/syslog/add"' in system_html
    and 'action="/system/monitoring/syslog/update"' in system_html
    and 'action="/system/monitoring/syslog/delete"' in system_html
    and 'action="/system/monitoring/syslog/toggle"' in system_html
    and "Was wird geloggt?" in system_html
    and '@app.post("/system/monitoring/syslog/add")' in main_py
    and '@app.post("/system/monitoring/syslog/update")' in main_py
    and '@app.post("/system/monitoring/syslog/delete")' in main_py
    and '@app.post("/system/monitoring/syslog/toggle")' in main_py
    and '"syslog-add",' in main_py
    and "edit_syslog=edit_syslog" in main_py
    and len(mon.SYSLOG_SOURCES) >= 5
    and "audit" in mon.SYSLOG_SOURCES
    and "ids" in mon.SYSLOG_SOURCES
    and "all" in mon.SYSLOG_SOURCES,
)

# ----------------------------------------------------------- templates sanity
check(
    "Changed templates keep balanced HTML/Jinja blocks",
    all(
        templates[name].count("<div") == templates[name].count("</div>")
        and templates[name].count("<section") == templates[name].count("</section>")
        and templates[name].count("<form") == templates[name].count("</form>")
        and templates[name].count("{% if") == templates[name].count("{% endif %}")
        for name in (
            "dashboard.html", "interfaces.html", "firewall.html", "routing.html",
            "scripts.html", "wireguard.html", "openconnect.html", "system.html",
            "qos.html", "s2s_form.html", "ipsec_proposal_form.html", "dnsfilter_panel.html",
        )
    ),
)

check("product version is 0.8.48", config.PRODUCT_VERSION == "0.8.48", config.PRODUCT_VERSION)

print()
if failures:
    print(f"FAILURES ({len(failures)}): " + "; ".join(failures))
    raise SystemExit(1)
print("All Phase 66 unit tests passed.")
