"""Phase 38 unit tests: dedicated DHCP page, live leases and per-interface DNS."""

from __future__ import annotations

import re
import sys
import tempfile
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))
import leases  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


base = (repo / "webgui" / "app" / "templates" / "base.html").read_text(encoding="utf-8")
interfaces = (repo / "webgui" / "app" / "templates" / "interfaces.html").read_text(encoding="utf-8")
dns_panel = (repo / "webgui" / "app" / "templates" / "dns_server_panel.html").read_text(encoding="utf-8")
dhcp = (repo / "webgui" / "app" / "templates" / "dhcp.html").read_text(encoding="utf-8")
dhcp_v4 = (repo / "webgui" / "app" / "templates" / "dhcp_v4_panel.html").read_text(encoding="utf-8")
dhcp_ipv6 = (repo / "webgui" / "app" / "templates" / "dhcp_ipv6_panel.html").read_text(encoding="utf-8")
dhcp_static = (repo / "webgui" / "app" / "templates" / "dhcp_static_panel.html").read_text(encoding="utf-8")
dhcp_leases = (repo / "webgui" / "app" / "templates" / "dhcp_leases_panel.html").read_text(encoding="utf-8")
app_js = (repo / "webgui" / "app" / "static" / "app.js").read_text(encoding="utf-8")
main_py = (repo / "webgui" / "app" / "main.py").read_text(encoding="utf-8")
root_py = (repo / "webgui" / "app" / "roothelper.py").read_text(encoding="utf-8")

# ------------------------------------------------------------------ navigation
check(
    "Sidebar has a dedicated DHCP entry",
    'href="/dhcp"' in base
    and "DHCP</a>" in base
    and "{% if page == 'dhcp' %}aria-current=\"page\"{% endif %}" in base,
)

# --------------------------------------------------------- DHCP template layout
check(
    "DHCP page has four tabs and panels in order",
    [m.group(1) for m in re.finditer(r'data-dhcp-tab="([^"]+)"', dhcp)] == ["v4", "ipv6", "static", "leases"]
    and [m.group(1) for m in re.finditer(r'data-dhcp-panel="([^"]+)"', dhcp)] == ["v4", "ipv6", "static", "leases"],
)
check(
    "DHCP page includes all DHCP partials",
    all(
        f'include "{name}"' in dhcp
        for name in (
            "dhcp_v4_panel.html",
            "dhcp_ipv6_panel.html",
            "dhcp_static_panel.html",
            "dhcp_leases_panel.html",
        )
    ),
)
check(
    "DHCPv4 panel configures per-interface DHCP server",
    "DHCPv4-Server pro Interface" in dhcp_v4
    and 'action="/dhcp/interface"' in dhcp_v4
    and 'name="iface"' in dhcp_v4
    and 'name="dhcp_enabled"' in dhcp_v4
    and 'name="dhcp_start"' in dhcp_v4
    and 'name="dhcp_end"' in dhcp_v4
    and 'name="dhcp_lease"' in dhcp_v4,
)
check(
    "IPv6 server and static leases live on the DHCP page",
    "IPv6-Server (SLAAC / DHCPv6)" in dhcp_ipv6
    and 'action="/dhcp/ipv6-server"' in dhcp_ipv6
    and "Statische DHCP-Leases" in dhcp_static
    and 'action="/dhcp/static/add"' in dhcp_static
    and 'action="/dhcp/static/update"' in dhcp_static
    and 'action="/dhcp/static/delete"' in dhcp_static
    and "edit_lease=" in dhcp_static,
)
check(
    "Current leases tab renders IPv4 dnsmasq and IPv6 Kea lease tables",
    "Aktuelle Leases" in dhcp_leases
    and "IPv4-Leases (dnsmasq)" in dhcp_leases
    and "IPv6-Leases (Kea DHCPv6)" in dhcp_leases
    and "leases_status.ipv4" in dhcp_leases
    and "leases_status.ipv6" in dhcp_leases
    and "/dhcp?tab=leases" in dhcp_leases
    and "lease.remaining_s|duration" in dhcp_leases,
)
check(
    "DHCP templates are section/form balanced",
    all(
        text.count("<section") == text.count("</section>")
        and text.count("<form") == text.count("</form>")
        for text in (dhcp, dhcp_v4, dhcp_ipv6, dhcp_static, dhcp_leases)
    ),
)
check("app.js handles DHCP tabs", "data-dhcp-tabs" in app_js and "data-dhcp-tab" in app_js and "data-dhcp-panel" in app_js)

# --------------------------------------------------- Interfaces / DNS separation
check(
    "Interfaces page no longer configures DHCP or DNS servers",
    'data-net-tab="dns"' not in interfaces
    and 'data-net-panel="dns"' not in interfaces
    and 'name="dhcp_enabled"' not in interfaces
    and 'name="dns_enabled"' not in interfaces
    and "DHCP-Server pro Interface: unter" in interfaces
    and "DNS-Server pro Interface: unter" in interfaces
    and 'href="/dhcp"' in interfaces
    and 'href="/dns?tab=server"' in interfaces,
)
check(
    "DNS page configures DNS server per interface",
    "DNS-Server pro Interface" in dns_panel
    and 'action="/dns/interface"' in dns_panel
    and 'name="iface"' in dns_panel
    and 'name="dns_enabled"' in dns_panel
    and "Interfaces &rarr; Vorschau und Anwenden" in dns_panel
    and 'href="/interfaces?tab=dns"' not in dns_panel,
)
check(
    "Interfaces edit no longer sends service fields and preserves existing settings",
    "interface_service_defaults" in main_py
    and '"dhcp_server": dhcp_from_form(form)' not in main_py.split("def interface_common_from_form")[1].split("def interface_service_defaults")[0]
    and '"dns": {"enabled": form.get("dns_enabled") == "on"}' not in main_py.split("def interface_common_from_form")[1].split("def interface_service_defaults")[0],
)

# -------------------------------------------------------------------- app routes
check(
    "Web app exposes DHCP/DNS routes and legacy redirects",
    '@app.get("/dhcp", response_class=HTMLResponse)' in main_py
    and '@app.post("/dhcp/interface")' in main_py
    and '@app.post("/dhcp/ipv6-server")' in main_py
    and '@app.post("/interfaces/ipv6-server")' in main_py
    and '@app.post("/dhcp/static/add")' in main_py
    and '@app.post("/interfaces/dhcp-static/add")' in main_py
    and '@app.post("/dhcp/static/update")' in main_py
    and '@app.post("/dhcp/static/delete")' in main_py
    and '@app.post("/dns/interface")' in main_py
    and 'RedirectResponse("/dhcp", status_code=303)' in main_py,
)
check(
    "Legacy lease/DNS edit links redirect into DHCP/DNS pages",
    '{"tab": "static", "edit_lease": request.query_params.get("edit_lease", "")}' in main_py
    and '{"tab": "server", "edit_dns": request.query_params.get("edit_dns", "")}' in main_py
    and 'error_url="/dhcp?tab=static"' in main_py,
)

# ------------------------------------------------------------------ root helper
check(
    "Root helper exposes dhcp-leases action",
    "import leases as leasemod" in root_py
    and "def dhcp_leases() -> dict:" in root_py
    and 'elif action == "dhcp-leases":' in root_py
    and 'leasemod.collect_leases(now=int(time.time()))' in root_py,
)
check(
    "Root helper reports lease sources and service states",
    'data["services"] = {' in root_py
    and '"dnsmasq": service_state("dnsmasq")' in root_py
    and '"kea_dhcp6": service_state("kea-dhcp6-server")' in root_py,
)

# --------------------------------------------------------------- lease parsing
NOW = 1_800_000_000
dns_text = f"""# comment
{NOW - 1} aa:bb:cc:dd:ee:01 192.168.88.50 expired *
{NOW + 3600} aa:bb:cc:dd:ee:02 192.168.88.51 printer 01:aa:bb
0 aa:bb:cc:dd:ee:03 192.168.88.52 nas *
not-a-valid-line
"""
dns_rows = leases.parse_dnsmasq_leases(dns_text, now=NOW)
check(
    "dnsmasq parser keeps active leases, skips expired/malformed",
    len(dns_rows) == 2
    and dns_rows[0]["address"] == "192.168.88.51"
    and dns_rows[0]["hostname"] == "printer"
    and dns_rows[0]["remaining_s"] == 3600
    and dns_rows[0]["client_id"] == "01:aa:bb"
    and dns_rows[1]["address"] == "192.168.88.52"
    and dns_rows[1]["hostname"] == "nas"
    and dns_rows[1]["infinite"] is True
    and dns_rows[1]["remaining_s"] is None,
)

kea_text = f"""address,duid,valid_lifetime,expire,subnet_id,pref_lifetime,lease_type,iaid,prefix_len,fqdn_fwd,fqdn_rev,hostname,hwaddr,state,user_context,hwtype,hwaddr_source,pool_id
fd00:88::64,00:01:aa,7200,{NOW + 3600},1,4500,0,307,128,0,0,laptop,92:aa:b6:fd:9f:8d,0,,1,2,0
fd00:88::64,00:01:aa,7200,{NOW + 3600},1,4500,0,307,128,0,0,laptop,92:aa:b6:fd:9f:8d,2,,1,2,0
fd00:88::65,00:01:bb,7200,{NOW + 3600},1,4500,0,308,128,0,0,declined,92:aa:b6:fd:9f:8e,1,,1,2,0
fd00:88::66,00:01:cc,7200,{NOW - 1},1,4500,0,309,128,0,0,expired,92:aa:b6:fd:9f:8f,0,,1,2,0
fd00:88::67,00:01:dd,7200,0,1,4500,0,310,128,0,0,infinite,92:aa:b6:fd:9f:90,0,,1,2,0
"""
kea_rows = leases.parse_kea_leases6(kea_text, now=NOW)
check(
    "Kea parser returns active state 0 leases only and handles infinite",
    len(kea_rows) == 2
    and kea_rows[0]["address"] == "fd00:88::64"
    and kea_rows[0]["hostname"] == "laptop"
    and kea_rows[0]["remaining_s"] == 3600
    and kea_rows[0]["mac"] == "92:aa:b6:fd:9f:8d"
    and kea_rows[1]["address"] == "fd00:88::67"
    and kea_rows[1]["infinite"] is True
    and kea_rows[1]["remaining_s"] is None,
)

interfaces_state = [
    {"name": "br0", "addresses": ["192.168.88.1/24", "fd00:88::1/64"]},
    {"name": "br1", "addresses": ["192.168.99.1/24"]},
]
leases.attach_interfaces(dns_rows, interfaces_state)
leases.attach_interfaces(kea_rows, interfaces_state)
check(
    "leases attach configured interface by subnet",
    [row["interface"] for row in dns_rows] == ["br0", "br0"]
    and [row["interface"] for row in kea_rows] == ["br0", "br0"],
)

with tempfile.TemporaryDirectory() as tmp:
    tmp_path = Path(tmp)
    dns_file = tmp_path / "dnsmasq.leases"
    kea_file = tmp_path / "kea-leases6.csv"
    dns_file.write_text(dns_text, encoding="utf-8")
    kea_file.write_text(kea_text, encoding="utf-8")
    collected = leases.collect_leases(dns_file, kea_file, now=NOW)
    check(
        "collect_leases reads both sources with metadata",
        collected["generated_at"] == NOW
        and len(collected["ipv4"]) == 2
        and len(collected["ipv6"]) == 2
        and collected["sources"]["dnsmasq"]["exists"] is True
        and collected["sources"]["dnsmasq"]["entries"] == 2
        and collected["sources"]["kea"]["entries"] == 2
        and collected["sources"]["kea"]["path"] == str(kea_file),
    )
    missing = leases.collect_leases(tmp_path / "none.leases", tmp_path / "none.csv", now=NOW)
    check(
        "collect_leases handles missing lease files",
        missing["ipv4"] == []
        and missing["ipv6"] == []
        and missing["sources"]["dnsmasq"]["exists"] is False
        and missing["sources"]["kea"]["exists"] is False
        and missing["sources"]["dnsmasq"]["error"] == "",
    )

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 38 unit tests passed.")
