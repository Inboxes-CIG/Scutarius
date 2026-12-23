"""Phase 60 unit tests: theme icons, DHCP options, logs, Torch filters, IP scan/NetBIOS."""

from __future__ import annotations

import copy
import importlib.util
import struct
import sys
import types
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

try:
    import yaml  # noqa: F401
except ModuleNotFoundError:  # local Windows dev environment without PyYAML
    _yaml = types.ModuleType("yaml")
    _yaml.safe_load = lambda text: {}
    _yaml.safe_dump = lambda data, **kwargs: ""
    _yaml.YAMLError = ValueError
    sys.modules["yaml"] = _yaml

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
    config = load("config")
    diagnostics = load("diagnostics")
    blocklog = load("blocklog")
    interfaces = load("interfaces")
    i18n = load("i18n")
    i18n_catalog = load("i18n_catalog")

    # ---------------------------------------------------------- theme icons
    theme_js = (APP / "static" / "theme.js").read_text(encoding="utf-8")
    base_html = (APP / "templates" / "base.html").read_text(encoding="utf-8")
    top_actions = (APP / "templates" / "_top_actions.html").read_text(encoding="utf-8")
    login_html = (APP / "templates" / "login.html").read_text(encoding="utf-8")
    check(
        "Theme toggle uses inline SVG icons without visible text labels",
        "textContent" not in theme_js
        and "theme-icon-sun" in top_actions
        and "theme-icon-moon" in top_actions
        and 'data-theme-toggle aria-label="Farbschema wechseln"' in top_actions
        and "theme-icon-sun" in login_html
        and "theme-icon-moon" in login_html
        and ">Hellmodus<" not in base_html
        and "\U0001f319" not in base_html
        and "\u2600" not in top_actions,
    )

    # ---------------------------------------------------------- DHCP options
    inventory = [
        {"name": "lan0", "mac": "08:00:27:aa:00:02", "kind": "physical"},
        {"name": "wan0", "mac": "08:00:27:aa:00:01", "kind": "physical"},
    ]
    state = {
        "version": interfaces.STATE_VERSION,
        "adopted": True,
        "zones": {
            "wan": {"label": "WAN", "outbound": False, "management": False, "fixed": True},
            "lan": {"label": "LAN", "outbound": True, "management": True, "fixed": True},
        },
        "interfaces": [
            {
                "name": "lan0",
                "kind": "physical",
                "zone": "lan",
                "addresses": ["192.168.56.1/24"],
                "dhcp_server": {
                    "enabled": True,
                    "start": "192.168.56.100",
                    "end": "192.168.56.200",
                    "lease": "12h",
                    "dns_servers": ["192.168.56.1", "9.9.9.9"],
                    "ntp_servers": ["192.168.56.1", "192.168.56.2"],
                    "domain": "lan.example.internal",
                    "gateway": "192.168.56.1",
                    "mtu": "1500",
                },
                "dns": {"enabled": True},
                "ipv6_server": interfaces.default_ipv6_server(),
                "managed": True,
            },
            {
                "name": "wan0",
                "kind": "physical",
                "zone": "wan",
                "addresses": ["203.0.113.2/24"],
                "dhcp_server": {"enabled": False},
                "dns": {"enabled": False},
                "ipv6_server": interfaces.default_ipv6_server(),
                "managed": True,
            },
        ],
        "vrrp": [],
        "dhcp_static": [],
        "dns_static": [],
        "dns": {"upstream": ["1.1.1.1", "9.9.9.9"]},
    }
    norm = interfaces.normalize_state(copy.deepcopy(state), inventory)
    lan_norm = next(item for item in norm["interfaces"] if item["name"] == "lan0")
    dhcp = lan_norm["dhcp_server"]
    check(
        "DHCP options normalize per interface",
        dhcp["dns_servers"] == ["192.168.56.1", "9.9.9.9"]
        and dhcp["ntp_servers"] == ["192.168.56.1", "192.168.56.2"]
        and dhcp["domain"] == "lan.example.internal"
        and dhcp["gateway"] == "192.168.56.1"
        and dhcp["mtu"] == 1500,
        str(dhcp),
    )
    dnsmasq_text, _active = interfaces.render_dnsmasq(norm)
    check(
        "dnsmasq renders DNS/NTP/domain/MTU options per DHCP interface tag",
        "dhcp-option=tag:if_lan0,option:router,192.168.56.1" in dnsmasq_text
        and "dhcp-option=tag:if_lan0,option:dns-server,192.168.56.1,9.9.9.9" in dnsmasq_text
        and "dhcp-option=tag:if_lan0,option:ntp-server,192.168.56.1,192.168.56.2" in dnsmasq_text
        and "dhcp-option=tag:if_lan0,option:domain-name,lan.example.internal" in dnsmasq_text
        and "dhcp-option=tag:if_lan0,option:interface-mtu,1500" in dnsmasq_text,
        dnsmasq_text,
    )
    default_norm = interfaces.normalize_state(
        {
            **copy.deepcopy(state),
            "interfaces": [
                {
                    "name": "lan0",
                    "kind": "physical",
                    "zone": "lan",
                    "addresses": ["192.168.56.1/24"],
                    "dhcp_server": {"enabled": True, "start": "192.168.56.100", "end": "192.168.56.200", "lease": "12h"},
                    "dns": {"enabled": True},
                    "ipv6_server": interfaces.default_ipv6_server(),
                    "managed": True,
                },
                {
                    "name": "wan0",
                    "kind": "physical",
                    "zone": "wan",
                    "addresses": ["203.0.113.2/24"],
                    "dhcp_server": {"enabled": False},
                    "dns": {"enabled": False},
                    "ipv6_server": interfaces.default_ipv6_server(),
                    "managed": True,
                },
            ],
        },
        inventory,
    )
    default_dhcp = next(
        item for item in default_norm["interfaces"] if item["name"] == "lan0"
    )["dhcp_server"]
    default_dnsmasq, _ = interfaces.render_dnsmasq(default_norm)
    check(
        "DHCP defaults keep automatic router/DNS and omit optional options",
        default_dhcp["dns_servers"] == []
        and default_dhcp["ntp_servers"] == []
        and default_dhcp["domain"] == ""
        and default_dhcp["gateway"] == ""
        and default_dhcp["mtu"] == 0
        and "dhcp-option=tag:if_lan0,option:router,192.168.56.1" in default_dnsmasq
        and "dhcp-option=tag:if_lan0,option:dns-server,192.168.56.1" in default_dnsmasq
        and "option:ntp-server" not in default_dnsmasq
        and "option:interface-mtu" not in default_dnsmasq,
    )
    for bad_dhcp, label in (
        ({"dns_servers": ["not-an-ip"]}, "invalid DNS"),
        ({"ntp_servers": ["192.168.56.999"]}, "invalid NTP"),
        ({"gateway": "10.0.0.1"}, "gateway outside subnet"),
        ({"gateway": "192.168.56.150"}, "gateway inside range"),
        ({"mtu": "500"}, "MTU below 576"),
        ({"domain": "bad domain!"}, "invalid domain"),
    ):
        bad_state = copy.deepcopy(state)
        bad_state["interfaces"][0]["dhcp_server"].update(bad_dhcp)
        failed = False
        try:
            interfaces.normalize_state(bad_state, inventory)
        except interfaces.InterfaceError:
            failed = True
        check(f"DHCP rejects {label}", failed)
    dhcp_v4_html = (APP / "templates" / "dhcp_v4_panel.html").read_text(encoding="utf-8")
    main_py = (APP / "main.py").read_text(encoding="utf-8")
    check(
        "DHCPv4 GUI and form expose DNS/NTP/gateway/domain/MTU fields",
        'name="dhcp_dns_servers"' in dhcp_v4_html
        and 'name="dhcp_ntp_servers"' in dhcp_v4_html
        and 'name="dhcp_gateway"' in dhcp_v4_html
        and 'name="dhcp_domain"' in dhcp_v4_html
        and 'name="dhcp_mtu"' in dhcp_v4_html
        and '"dns_servers": _address_list_from_value(form.get("dhcp_dns_servers"' in main_py
        and '"ntp_servers": _address_list_from_value(form.get("dhcp_ntp_servers"' in main_py,
    )

    # ---------------------------------------------------------- logs / audit / suricata
    sur_block = blocklog.suricata_block_entry(
        {
            "time": "2026-12-22T12:00:00.123456+0100",
            "signature": "ET EXPLOIT Test",
            "sid": 2000001,
            "action": "blocked",
            "src_ip": "203.0.113.5",
            "dst_ip": "192.168.56.10",
            "src_port": 4444,
            "dst_port": 443,
            "proto": "TCP",
            "in_iface": "br0",
        }
    )
    sur_allowed = blocklog.suricata_block_entry(
        {"time": "2026-12-22T12:00:01+0100", "signature": "Allowed", "sid": 1, "action": "allowed", "src_ip": "1.1.1.1", "dst_ip": "2.2.2.2"}
    )
    check(
        "Suricata blocked/drop events convert to Block-Log entries; allowed alerts are ignored",
        sur_block is not None
        and sur_block["origin"] == "suricata"
        and sur_block["action"] == "block"
        and sur_block["reason"] == "suricata-2000001"
        and sur_block["reason_label"] == "Suricata: ET EXPLOIT Test"
        and sur_block["src"] == "203.0.113.5"
        and sur_block["dpt"] == "443"
        and sur_block["in"] == "br0"
        and sur_allowed is None,
        str(sur_block),
    )
    root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
    logs_html = (APP / "templates" / "logs.html").read_text(encoding="utf-8")
    app_js = (APP / "static" / "app.js").read_text(encoding="utf-8")
    check(
        "Service logs support unit/full journal/syslog, regex filter and follow API",
        "def logs(unit: str, lines: int = 200, query: str = \"\", source: str = \"unit\") -> str:" in root_py
        and "source not in (\"unit\", \"journal\", \"syslog\")" in root_py
        and 'f"--grep={pattern.pattern}", "--case-sensitive=no"' in root_py
        and 'Path("/var/log/syslog")' in root_py
        and '@app.get("/api/logs")' in main_py
        and "def api_logs(request: Request):" in main_py
        and 'data-logs-form' in logs_html
        and 'data-logs-follow' in logs_html
        and 'name="source"' in logs_html
        and 'name="q"' in logs_html
        and "Verarbeite Logs…" in logs_html
        and 'fetch("/api/logs?"' in app_js
        and "window.setInterval(loadLogs, 2000)" in app_js,
    )
    check(
        "Block-Log merges Suricata blocked alerts from EVE",
        "blocklogmod.suricata_block_entry(record)" in root_py
        and "_eve_tail_events(min(limit, 500), event_type=\"alert\", skip_stats=True)" in root_py
        and "Suricata-Block/Drop/Reject-Events" in logs_html
        and "e.get('origin') == 'suricata'" in logs_html,
    )
    check(
        "Audit-Log is under Logs and old System audit URL redirects",
        'href="/logs?tab=audit">Audit-Log</a>' in logs_html
        and 'data-sys-tab="audit"' not in (APP / "templates" / "system.html").read_text(encoding="utf-8")
        and 'return RedirectResponse("/logs?tab=audit", status_code=303)' in main_py
        and 'security.read_audit_entries(limit=min(lines, 1000), query=query)' in main_py,
    )

    # ---------------------------------------------------------- Torch filters + JS fix
    resolved = diagnostics.resolve_flow_interfaces(
        [
            {"src": "192.168.56.5", "dst": "10.0.2.15", "src_if": ""},
        ],
        [
            {"name": "lan0", "addresses": ["192.168.56.1/24"]},
            {"name": "wan0", "addresses": ["10.0.2.15/24"]},
        ],
    )
    check(
        "Conntrack flow interface inference resolves LAN/WAN endpoints",
        resolved[0]["iface_src"] == "lan0"
        and resolved[0]["iface_dst"] == "wan0"
        and resolved[0]["iface"] == "lan0 -> wan0",
        str(resolved),
    )
    diagnose_html = (APP / "templates" / "diagnose.html").read_text(encoding="utf-8")
    check(
        "Torch root helper/API/UI support interface, IP, port, proto and limit filters",
        "def _parse_port_filter(" in root_py
        and "def torch_data(" in root_py
        and "iface_q" in root_py and "port_ranges" in root_py
        and 'request.query_params.get("iface", "")' in main_py
        and 'request.query_params.get("ip", "")' in main_py
        and 'request.query_params.get("port", "")' in main_py
        and 'data-torch-filter="iface"' in diagnose_html
        and 'data-torch-filter="ip"' in diagnose_html
        and 'data-torch-filter="port"' in diagnose_html
        and 'data-torch-filter="proto"' in diagnose_html
        and 'data-torch-filter="limit"' in diagnose_html
        and "torchFilterParams" in app_js
        and "flow.iface" in app_js,
    )
    torch_iife = app_js.split("Phase 7: Torch live traffic", 1)[1].split("Phase 7: diagnostics", 1)[0] if "Phase 7: diagnostics" in app_js.split("Phase 7: Torch live traffic", 1)[1] else app_js.split("Phase 7: Torch live traffic", 1)[1].split("(function () {\n  if (document.querySelector(\"[data-update-running]\"))", 1)[0]
    check(
        "Torch JS defines its own translation helper (fixes ReferenceError/empty table)",
        "function tr(de, en)" in torch_iife
        and "Lade Torch…" in torch_iife
        and "Keine Conntrack-Verbindungen vorhanden (Quelle:" in torch_iife,
    )

    # ---------------------------------------------------------- IP scan + NetBIOS
    scan_argv, _, _ = diagnostics.build_scan({"target": "192.168.56.0/24", "profile": "discovery"})
    check(
        "IP scan discovery requests nmap XML for host parsing",
        "-oX" in scan_argv and scan_argv[-1] == "192.168.56.0/24",
        str(scan_argv),
    )
    xml_sample = """<?xml version="1.0"?><nmaprun>
      <host><status state="up"/><address addr="192.168.56.10" addrtype="ipv4"/><address addr="08:00:27:AA:BB:CC" addrtype="mac" vendor="Oracle"/><hostnames><hostname name="fw01.lan" type="PTR"/></hostnames></host>
      <host><status state="down"/><address addr="192.168.56.11" addrtype="ipv4"/></host>
      <host><status state="up"/><address addr="192.168.56.20" addrtype="ipv4"/></host>
    </nmaprun>"""
    hosts = diagnostics.parse_nmap_xml_hosts(xml_sample)
    check(
        "Nmap XML parser returns only responding hosts sorted by IP",
        len(hosts) == 2
        and hosts[0]["ip"] == "192.168.56.10"
        and hosts[0]["hostname"] == "fw01.lan"
        and hosts[0]["mac"] == "08:00:27:AA:BB:CC"
        and hosts[0]["vendor"] == "Oracle"
        and hosts[1]["ip"] == "192.168.56.20",
        str(hosts),
    )
    names = [b"WORKSTATION\x00\x00\x00\x00\x00", b"DOMAIN\x1b\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"]
    records = b""
    for idx, name_blob in enumerate(names):
        name16 = (name_blob + b"\x00" * 16)[:16]
        flags = 0x0400 if idx == 0 else 0x8400
        records += name16 + struct.pack("!H", flags)
    rdata = bytes([len(names)]) + records
    header = struct.pack("!HHHHHH", 0x4242, 0x8400, 0, 1, 0, 0)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 0x0021, 0x0001, 0, len(rdata)) + rdata
    packet = header + answer
    check(
        "NetBIOS NBSTAT parser extracts workstation name",
        diagnostics.nbstat_query_packet()[:2] == b"\x42\x42"
        and diagnostics.parse_nbstat_names(packet) == ["WORKSTATION"],
        str(diagnostics.parse_nbstat_names(packet)),
    )
    check(
        "IP scan root helper parses hosts and resolves NetBIOS names",
        "diagmod.parse_nmap_xml_hosts(output)" in root_py
        and "diagmod.query_netbios_name(host[\"ip\"], timeout=0.4)" in root_py
        and "ThreadPoolExecutor" in root_py
        and "scan_result.get('hosts')" in diagnose_html
        and "NetBIOS-Name" in diagnose_html
        and "Keine antwortenden IPs im Netzbereich gefunden." in diagnose_html,
    )
    check(
        "All template keys are translated and new texts have EN",
        all(
            key in i18n_catalog.TEXT_EN
            for template in (APP / "templates").glob("*.html")
            for key in i18n.extract_template_keys(template.read_text(encoding="utf-8"))
        )
        and i18n_catalog.TEXT_EN.get("NetBIOS-Name") == "NetBIOS name"
        and i18n_catalog.TEXT_EN.get("Verarbeite Logs…") == "Processing logs…"
        and i18n_catalog.TEXT_EN.get("Verbindungen (Conntrack)") == "Connections (conntrack)",
    )
    check("product version is 0.8.25", config.PRODUCT_VERSION == "0.8.25", config.PRODUCT_VERSION)

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 60 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
