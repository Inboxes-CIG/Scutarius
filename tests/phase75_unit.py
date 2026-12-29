"""Phase 75 unit tests: IPsec active tab, unified VPN log and rsyslog source."""

from __future__ import annotations

import sys
from datetime import timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import config  # noqa: E402
import i18n  # noqa: E402
import i18n_catalog  # noqa: E402
import monitoring as mon  # noqa: E402
import openvpn as ov  # noqa: E402
import s2s as s2smod  # noqa: E402
import vpnlog  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


# ------------------------------------------------------------ state / services
state = vpnlog.default_state()
check(
    "VPN log state contains all VPN service sections",
    state["version"] == 2
    and all(
        service in state and state[service]["active"] == {} and state[service]["events"] == []
        for service in ("wireguard", "openconnect", "openvpn_user", "openvpn_s2s", "openvpn_client", "ipsec")
    ),
    str(state),
)
legacy = vpnlog.normalize_state(
    {
        "version": 1,
        "wireguard": {
            "active": {},
            "events": [{"service": "wireguard", "type": "connect", "time": 10, "peer": "p1"}],
        },
        "openconnect": {"active": {}, "events": []},
    }
)
check(
    "Old version 1 VPN log state upgrades with empty new sections",
    len(legacy["wireguard"]["events"]) == 1
    and legacy["openvpn_user"]["events"] == []
    and legacy["ipsec"]["active"] == {},
    str(legacy),
)

# ------------------------------------------------------- unified service events
emitted: list[dict] = []
user_samples = [
    {
        "key": "1|1000|alice|203.0.113.5",
        "since": 1000,
        "fields": {
            "user": "alice",
            "session_id": "1",
            "remote_ip": "203.0.113.5",
            "vpn_ip": "10.40.0.2",
            "vpn_ip6": "fd40::2",
        },
    }
]
check(
    "OpenVPN user session connect is recorded and emitted",
    vpnlog.record_service_snapshot(
        state,
        "openvpn_user",
        user_samples,
        now=1100,
        emitted=emitted,
        disconnect_reason="terminated",
    )
    is True
    and len(state["openvpn_user"]["active"]) == 1
    and len(emitted) == 1
    and emitted[0]["type"] == "connect"
    and emitted[0]["service"] == "openvpn_user"
    and emitted[0]["user"] == "alice"
    and emitted[0]["vpn_ip6"] == "fd40::2",
    str(emitted),
)
check(
    "OpenVPN user session polling is idempotent",
    vpnlog.record_service_snapshot(
        state,
        "openvpn_user",
        user_samples,
        now=1150,
        emitted=emitted,
        disconnect_reason="terminated",
    )
    is False
    and len(emitted) == 1,
)
disconnect_emitted: list[dict] = []
check(
    "OpenVPN user session disconnect includes reason and duration",
    vpnlog.record_service_snapshot(
        state,
        "openvpn_user",
        [],
        now=1300,
        emitted=disconnect_emitted,
        disconnect_reason="terminated",
    )
    is True
    and not state["openvpn_user"]["active"]
    and disconnect_emitted[-1]["type"] == "disconnect"
    and disconnect_emitted[-1]["reason"] == "terminated"
    and disconnect_emitted[-1]["duration_s"] == 300
    and disconnect_emitted[-1]["user"] == "alice",
    str(disconnect_emitted),
)

# unavailable / stopped handling for OpenVPN client style service
client_state = vpnlog.default_state()
client_samples = [
    {
        "key": "abcdef123456|2000",
        "since": 2000,
        "fields": {
            "peer": "uplink",
            "peer_id": "abcdef123456",
            "vpn_ip": "10.50.0.2",
            "remote_ip": "198.51.100.20",
            "endpoint": "198.51.100.20:1194",
        },
    }
]
vpnlog.record_service_snapshot(client_state, "openvpn_client", client_samples, now=2100)
check(
    "Client sample survives unavailable poll and tracks explicit stop",
    vpnlog.record_service_snapshot(
        client_state,
        "openvpn_client",
        [],
        now=2200,
        unavailable_keys={"abcdef123456|2000"},
    )
    is False
    and len(client_state["openvpn_client"]["active"]) == 1
    and vpnlog.record_service_snapshot(
        client_state,
        "openvpn_client",
        [],
        now=2300,
        stop_keys={"abcdef123456|2000"},
    )
    is True
    and client_state["openvpn_client"]["events"][-1]["reason"] == "service_stopped"
    and client_state["openvpn_client"]["events"][-1]["duration_s"] == 300,
    str(client_state["openvpn_client"]),
)

# OpenVPN S2S and IPsec use the same generic recorder
s2s_state = vpnlog.default_state()
vpnlog.record_service_snapshot(
    s2s_state,
    "openvpn_s2s",
    [
        {
            "key": "3|3000|111111111111|192.0.2.20",
            "since": 3000,
            "fields": {
                "peer": "branch-a",
                "peer_id": "111111111111",
                "vpn_ip": "10.50.0.2",
                "remote_ip": "192.0.2.20",
            },
        }
    ],
    now=3100,
    disconnect_reason="terminated",
)
check(
    "OpenVPN site-to-site peer event is recorded",
    s2s_state["openvpn_s2s"]["events"][0]["service"] == "openvpn_s2s"
    and s2s_state["openvpn_s2s"]["events"][0]["peer"] == "branch-a"
    and vpnlog.active_counts(s2s_state)["openvpn_s2s"] == 1,
    str(s2s_state["openvpn_s2s"]),
)
ipsec_state = vpnlog.default_state()
vpnlog.record_service_snapshot(
    ipsec_state,
    "ipsec",
    [
        {
            "key": "site-a",
            "since": 4000,
            "fields": {
                "connection": "site-a",
                "peer": "fw02.example",
                "remote_ip": "198.51.100.20",
                "local_ip": "192.168.56.10",
                "remote_ts": "192.168.77.0/24",
            },
        }
    ],
    now=4100,
    disconnect_reason="unreachable",
)
ipsec_emitted: list[dict] = []
check(
    "IPsec connection disconnect is recorded as unreachable",
    vpnlog.record_service_snapshot(
        ipsec_state,
        "ipsec",
        [],
        now=4200,
        emitted=ipsec_emitted,
        disconnect_reason="unreachable",
    )
    is True
    and ipsec_emitted[-1]["reason"] == "unreachable"
    and ipsec_emitted[-1]["connection"] == "site-a"
    and ipsec_emitted[-1]["remote_ts"] == "192.168.77.0/24"
    and ipsec_emitted[-1]["duration_s"] == 200,
    str(ipsec_emitted),
)

# reason and emitted propagation for existing WireGuard / OpenConnect
wg_state = vpnlog.default_state()
wg_emitted: list[dict] = []
vpnlog.record_wireguard_snapshot(
    wg_state,
    [
        {
            "interface": "wg0",
            "pubkey": "PK1",
            "peer": "Alice",
            "peer_id": "p1",
            "vpn_ip": "10.10.0.2/32",
            "endpoint": "198.51.100.7:51820",
            "handshake": 1000,
        }
    ],
    now=1100,
    emitted=wg_emitted,
)
vpnlog.record_wireguard_snapshot(wg_state, [], now=1300, emitted=wg_emitted)
check(
    "WireGuard emits connect and unreachable disconnect with reason",
    len(wg_emitted) == 2
    and wg_emitted[0]["type"] == "connect"
    and wg_emitted[1]["type"] == "disconnect"
    and wg_emitted[1]["reason"] == "unreachable",
    str(wg_emitted),
)
oc_state = vpnlog.default_state()
oc_emitted: list[dict] = []
vpnlog.record_openconnect_snapshot(
    oc_state,
    [
        {
            "id": "s1",
            "user": "alice",
            "group": "g1",
            "group_label": "HomeOffice",
            "remote_ip": "203.0.113.5",
            "vpn_ip": "10.30.0.2",
            "device": "AnyConnect",
            "raw_connected_at": 2000,
        }
    ],
    now=2100,
    emitted=oc_emitted,
)
vpnlog.record_openconnect_snapshot(
    oc_state, [], now=2200, running=False, emitted=oc_emitted
)
check(
    "OpenConnect stop emits service_stopped disconnect",
    len(oc_emitted) == 2
    and oc_emitted[-1]["reason"] == "service_stopped"
    and oc_emitted[-1]["service"] == "openconnect",
    str(oc_emitted),
)

# ------------------------------------------------------------ combined queries
combined = vpnlog.default_state()
vpnlog.record_service_snapshot(
    combined,
    "openvpn_user",
    [{"key": "u", "since": 5000, "fields": {"user": "bob", "remote_ip": "203.0.113.9"}}],
    now=5100,
)
vpnlog.record_service_snapshot(
    combined,
    "ipsec",
    [{"key": "site-b", "since": 5200, "fields": {"connection": "site-b", "remote_ip": "198.51.100.30"}}],
    now=5300,
)
recent = vpnlog.recent_events(combined, 10)
check(
    "Combined VPN events include all services sorted newest first",
    [item["service"] for item in recent] == ["ipsec", "openvpn_user"]
    and recent[0]["time"] >= recent[1]["time"],
    str(recent),
)
check(
    "VPN log search matches service, participant, reason and text",
    len(vpnlog.search_events(combined, "ipsec")) == 1
    and len(vpnlog.search_events(combined, "bob")) == 1
    and len(vpnlog.search_events(combined, "OpenVPN")) == 1
    and vpnlog.event_matches({"service": "ipsec", "type": "disconnect", "reason": "unreachable"}, "nicht erreichbar")
    and vpnlog.event_matches({"service": "openvpn_s2s", "type": "connect"}, "Site-to-Site"),
)

# ------------------------------------------------------------- text log lines
line = vpnlog.format_event_line(
    {
        "service": "openvpn_user",
        "type": "disconnect",
        "time": 1700000000,
        "user": "alice",
        "vpn_ip": "10.40.0.2",
        "remote_ip": "203.0.113.5",
        "reason": "terminated",
        "duration_s": 300,
    },
    tz=timezone.utc,
)
check(
    "Formatted VPN log line is single-line key=value with timestamp and reason",
    line.startswith("2023-11-14T22:13:20+00:00 event=disconnect service=openvpn_user ")
    and 'user="alice"' in line
    and 'vpn_ip="10.40.0.2"' in line
    and 'reason="terminated"' in line
    and line.endswith("duration_s=300")
    and "\n" not in line,
    line,
)
injection = vpnlog.format_event_line(
    {"service": "wireguard", "type": "connect", "time": 1, "peer": "evil\nline"},
    tz=timezone.utc,
)
check(
    "VPN log line escapes control characters in values",
    "\n" not in injection and 'peer="evil\\nline"' in injection,
    injection,
)

# ----------------------------------------------------------- swanctl parser
SAS_FIXTURE = """home: #1, ESTABLISHED, IKEv2, 6fd55d95f66b4a67_i* cea64d4a303e0ca2_r
  local  'carol@strongswan.org' @ 192.168.0.100[4500]
  remote 'moon.strongswan.org' @ 192.0.2.1[4500]
  AES_CBC-128/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/CURVE_25519
  established 2m 3s ago, rekeying in 14043s
  net: #1, reqid 1, INSTALLED, TUNNEL, ESP:AES_GCM_16-128
    installed 1s ago, rekeying in 3397s, expires in 3959s
    in  c8931e89,     84 bytes,     1 packets,     0s ago
    out cee78125,     84 bytes,     1 packets,     0s ago
    local  192.168.0.100/32
    remote 10.1.0.0/16

site-b: #2, ESTABLISHED, IKEv1, abc_i* def_r
  local  'fw01.example' @ 192.168.56.10[500]
  remote 'fw03.example' @ 2001:db8::3[500]
  AES_CBC-256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/MODP_2048
  established 1h 2m 3s ago, rekeying in 21000s
  tunnel-b: #5, reqid 7, INSTALLED, TUNNEL, ESP:AES_CBC-256
    installed 4m 5s ago, rekeying in 100s, expires in 200s
    in  aaaa1111, 1024 bytes, 10 packets, 3s ago
    out bbbb2222, 2048 bytes, 20 packets, 4s ago
    local  192.168.56.0/24
    remote 192.168.77.0/24
"""
parsed = s2smod.parse_swanctl_sas(SAS_FIXTURE, now=10000)
check(
    "swanctl parser extracts IKE SAs with identities and timers",
    parsed["active_ikes"] == 2
    and parsed["ikes"][0]["name"] == "home"
    and parsed["ikes"][0]["version"] == "IKEv2"
    and parsed["ikes"][0]["local_id"] == "carol@strongswan.org"
    and parsed["ikes"][0]["local_ip"] == "192.168.0.100"
    and parsed["ikes"][0]["local_port"] == "4500"
    and parsed["ikes"][0]["remote_ip"] == "192.0.2.1"
    and parsed["ikes"][0]["established_s"] == 123
    and parsed["ikes"][0]["established_at"] == 9877
    and parsed["ikes"][0]["rekey_in_s"] == 14043
    and parsed["ikes"][1]["remote_ip"] == "2001:db8::3"
    and parsed["ikes"][1]["established_s"] == 3723,
    str(parsed["ikes"]),
)
check(
    "swanctl parser extracts child SAs with traffic selectors and counters",
    parsed["active_sas"] == 2
    and parsed["sas"][0]["connection"] == "home"
    and parsed["sas"][0]["name"] == "net"
    and parsed["sas"][0]["proposal"] == "ESP:AES_GCM_16-128"
    and parsed["sas"][0]["installed_s"] == 1
    and parsed["sas"][0]["rekey_in_s"] == 3397
    and parsed["sas"][0]["expires_in_s"] == 3959
    and parsed["sas"][0]["bytes_in"] == 84
    and parsed["sas"][0]["packets_out"] == 1
    and parsed["sas"][0]["local_ts"] == ["192.168.0.100/32"]
    and parsed["sas"][0]["remote_ts"] == ["10.1.0.0/16"]
    and parsed["sas"][1]["connection"] == "site-b"
    and parsed["sas"][1]["bytes_out"] == 2048
    and parsed["sas"][1]["remote_ts"] == ["192.168.77.0/24"],
    str(parsed["sas"]),
)
empty_parsed = s2smod.parse_swanctl_sas("", now=10000)
check(
    "swanctl parser handles empty output",
    empty_parsed["ikes"] == [] and empty_parsed["sas"] == [],
)

# --------------------------------------------------------- OpenVPN client mgmt
PEM_CA = "-----BEGIN CERTIFICATE-----\nMIIBCA\n-----END CERTIFICATE-----\n"
PEM_CERT = "-----BEGIN CERTIFICATE-----\nMIIBCB\n-----END CERTIFICATE-----\n"
PEM_KEY = "-----BEGIN PRIVATE KEY-----\nMIIBCK\n-----END PRIVATE KEY-----\n"
client = ov.normalize_s2s_state(
    {
        "clients": [
            {
                "id": "abcdef123456",
                "name": "uplink",
                "enabled": True,
                "remote_host": "198.51.100.20",
                "remote_port": "1194",
                "proto": "udp",
                "ca_cert": PEM_CA,
                "client_cert": PEM_CERT,
                "client_key": PEM_KEY,
                "remote_networks": "192.168.77.0/24",
            }
        ]
    }
)["clients"][0]
client_conf = ov.render_s2s_client_config(client)
check(
    "Outgoing OpenVPN client gets a root-only management socket and state parser",
    "management /run/scutarius-openvpn-client-abcdef123456.sock unix" in client_conf
    and "management-client-user root" in client_conf
    and "management-client-group root" in client_conf
    and ov.client_socket_path("abcdef123456").name == "scutarius-openvpn-client-abcdef123456.sock",
    client_conf,
)
mgmt_state = ov.parse_management_state(
    "1700000000,RECONNECTING,connection-reset,10.50.0.2,198.51.100.20,1194,,,\n"
    "1700000123,CONNECTED,SUCCESS,10.50.0.2,198.51.100.20,1194,fd50::2,2001:db8::20\n"
    "END\n"
)
mgmt_down = ov.parse_management_state(
    "1700000200,RECONNECTING,connection-reset,10.50.0.2,198.51.100.20,1194,,,\nEND\n"
)
mgmt_v27 = ov.parse_management_state(
    "1798531450,CONNECTED,SUCCESS,10.50.0.2,192.168.56.10,1195,,,fd50::1000\nEND\n"
)
check(
    "OpenVPN management state parser returns latest connected/reconnecting state",
    mgmt_state is not None
    and mgmt_state["connected"] is True
    and mgmt_state["time"] == 1700000123
    and mgmt_state["local_ip"] == "10.50.0.2"
    and mgmt_state["local_ip6"] == "fd50::2"
    and mgmt_down is not None
    and mgmt_down["connected"] is False
    and mgmt_down["detail"] == "CONNECTION-RESET"
    and mgmt_v27 is not None
    and mgmt_v27["local_ip6"] == "fd50::1000"
    and ov.parse_management_state("END") is None,
    str((mgmt_state, mgmt_down, mgmt_v27)),
)

# -------------------------------------------------------- rsyslog / monitoring
conf_vpn = mon.render_syslog_conf(
    {
        "syslog": {
            "targets": [
                {
                    "id": "t1",
                    "name": "SIEM",
                    "enabled": True,
                    "host": "192.0.2.50",
                    "port": 514,
                    "proto": "udp",
                    "sources": ["vpn"],
                }
            ]
        }
    }
)
conf_all = mon.render_syslog_conf(
    {
        "syslog": {
            "targets": [
                {
                    "id": "t2",
                    "name": "All",
                    "enabled": True,
                    "host": "192.0.2.51",
                    "port": 514,
                    "proto": "tcp",
                    "sources": ["all"],
                }
            ]
        }
    }
)
check(
    "Monitoring offers a dedicated VPN syslog source",
    "vpn" in mon.SYSLOG_SOURCES
    and "VPN-Verbindungsprotokoll" in mon.SYSLOG_SOURCES["vpn"],
    str(mon.SYSLOG_SOURCES),
)
check(
    "rsyslog config tails vpn.log and selects scutarius-vpn for VPN source",
    'File="/var/log/scutarius/vpn.log" Tag="scutarius-vpn"' in conf_vpn
    and "scutarius-vpn" in conf_vpn
    and "scutarius-audit" not in conf_vpn
    and "$syslogtag startswith 'scutarius-vpn'" in conf_vpn
    and 'File="/var/log/scutarius/vpn.log" Tag="scutarius-vpn"' in conf_all
    and "*.*" in conf_all,
    conf_vpn,
)
normalized_target = mon.normalize_syslog(
    {
        "targets": [
            {
                "id": "vpn00001",
                "name": "VPN",
                "enabled": True,
                "host": "192.0.2.60",
                "port": 514,
                "proto": "udp",
                "sources": ["vpn"],
            }
        ]
    }
)
check(
    "VPN syslog source is accepted by monitoring validation",
    normalized_target["targets"][0]["sources"] == ["vpn"],
    str(normalized_target),
)

# -------------------------------------------------------------- UI / wiring
main_py = (APP / "main.py").read_text(encoding="utf-8")
root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
ipsec_html = (APP / "templates" / "ipsec.html").read_text(encoding="utf-8")
logs_html = (APP / "templates" / "logs.html").read_text(encoding="utf-8")
dashboard_html = (APP / "templates" / "dashboard.html").read_text(encoding="utf-8")
system_html = (APP / "templates" / "system.html").read_text(encoding="utf-8")
openvpn_html = (APP / "templates" / "openvpn.html").read_text(encoding="utf-8")
install_sh = (REPO / "provision" / "install.sh").read_text(encoding="utf-8")
verify_sh = (REPO / "provision" / "verify.sh").read_text(encoding="utf-8")

check(
    "IPsec page has an extra tab for active connections and active SAs",
    'data-ipsec-tab="active"' in ipsec_html
    and 'data-ipsec-panel="active"' in ipsec_html
    and "Aktive Verbindungen (IKE-SA)" in ipsec_html
    and "Aktive SAs (Child-SAs)" in ipsec_html
    and "ipsec_active.ikes" in ipsec_html
    and "ipsec_active.sas" in ipsec_html
    and 'if active_tab not in ("s2s", "profiles", "active"):' in main_py
    and 'json_call("ipsec-active", timeout=30)' in main_py
    and 'elif action == "ipsec-active":' in root_py
    and "def ipsec_active() -> dict:" in root_py
    and 'run(["swanctl", "--list-sas"], timeout=20)' in root_py,
)
check(
    "Root helper collects all VPN types into unified log state and text log",
    "VPN_LOG_TEXT_FILE = Path(\"/var/log/scutarius/vpn.log\")" in root_py
    and "def _append_vpn_log_text(" in root_py
    and "def _vpn_log_collect_all(" in root_py
    and "def _openvpn_user_log_samples(" in root_py
    and "def _openvpn_s2s_log_samples(" in root_py
    and "def _openvpn_client_log_samples(" in root_py
    and "def _ipsec_log_samples(" in root_py
    and 'vpnlogmod.record_service_snapshot(' in root_py
    and 'service_state("scutarius-openvpn-user.service")' in root_py
    and 'service_state("scutarius-openvpn-s2s-server.service")' in root_py
    and 'f"scutarius-openvpn-client@{cid}.service"' in root_py
    and 's2smod.parse_swanctl_sas(proc.stdout, now=now)' in root_py
    and "_persist_vpn_log(" in root_py
    and "_append_vpn_log_text(emitted)" in root_py,
)
check(
    "Installer and verify create/check the unified VPN log file and rsyslog access",
    "/var/log/scutarius/vpn.log" in install_sh
    and "-m 0751 /var/log/scutarius" in install_sh
    and "-exec chgrp adm" in install_sh
    and "VPN-Log vorhanden" in verify_sh
    and "VPN-Log fuer rsyslog lesbar" in verify_sh
    and 'shutil.chown(path, "root", "adm")' in root_py
    and "_append_log_line(Path(\"/var/log/scutarius/net.log\"), message)" in root_py
    and "scutarius-vpnlog.timer" in install_sh,
)
check(
    "Logs page has a unified VPN log tab with filter and table",
    'href="/logs?tab=vpn">VPN-Log</a>' in logs_html
    and "{% elif tab == 'vpn' %}" in logs_html
    and "VPN-Verbindungsprotokoll" in logs_html
    and "vpn_entries" in logs_html
    and 'name="tab" value="vpn"' in logs_html
    and 'if tab not in ("services", "blocks", "audit", "vpn"):' in main_py
    and "vpnlogmod.search_events(" in main_py
    and "vpn_entries=vpn_entries" in main_py
    and "vpn_query=query" in main_py,
)
check(
    "Dashboard and system monitoring show unified VPN log links/source",
    "vpn_service_labels.get(e.service, e.service)|tr" in dashboard_html
    and "vpn_active.ipsec" in dashboard_html
    and 'href="/logs?tab=vpn">VPN-Log</a>' in dashboard_html
    and "vpn_reason_labels" in dashboard_html
    and "VPN-Verbindungsprotokoll" in system_html
    and "vpn.log" in system_html
    and "syslog_sources=monmod.SYSLOG_SOURCES" in main_py
    and "VPN-Log öffnen" in openvpn_html,
)
check(
    "Changed templates keep balanced HTML/Jinja blocks",
    all(
        text.count("<div") == text.count("</div>")
        and text.count("<section") == text.count("</section>")
        and text.count("<form") == text.count("</form>")
        and text.count("{% if") == text.count("{% endif %}")
        and text.count("{% for") == text.count("{% endfor %}")
        for text in (ipsec_html, logs_html, dashboard_html, system_html, openvpn_html)
    ),
)
missing_i18n = [
    (template.name, key)
    for template in (APP / "templates").glob("*.html")
    for key in i18n.extract_template_keys(template.read_text(encoding="utf-8"))
    if key and key not in i18n_catalog.TEXT_EN
]
check(
    "New VPN log and active IPsec strings are translated to English",
    not missing_i18n
    and i18n_catalog.TEXT_EN.get("VPN-Log") == "VPN log"
    and i18n_catalog.TEXT_EN.get("VPN-Verbindungsprotokoll") == "VPN connection log"
    and i18n_catalog.TEXT_EN.get("Aktive Verbindungen &amp; SAs") == "Active connections &amp; SAs"
    and i18n_catalog.RUNTIME_EN.get("OpenVPN User-VPN") == "OpenVPN user VPN"
    and i18n_catalog.RUNTIME_EN.get("nicht erreichbar") == "unreachable",
    str(missing_i18n[:5]),
)

check("product version is 0.8.41", config.PRODUCT_VERSION == "0.8.41", config.PRODUCT_VERSION)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 75 unit tests passed.")
