"""Phase 22 unit tests: unified DNS menu (Server / Filter / Dynamic DNS)."""

from __future__ import annotations

import re
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
templates = repo / "webgui" / "app" / "templates"
failures: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


base = (templates / "base.html").read_text(encoding="utf-8")
check("sidebar has DNS menu item", 'href="/dns"' in base and "DNS</a>" in base and "{% if page == 'dns' %}aria-current=\"page\"{% endif %}" in base)
check("sidebar no separate Dynamic DNS/DNS-Filter entries", 'href="/ddns"' not in base and 'href="/dnsfilter"' not in base and "Dynamic DNS</a>" not in base and "DNS-Filter</a>" not in base)
check("sidebar still has Netzwerk/Sicherheit sections", "Netzwerk" in base and "Sicherheit" in base and 'href="/ids"' in base)

dns = (templates / "dns.html").read_text(encoding="utf-8")
check(
    "DNS page has three tabs + three panels in order",
    [m.group(1) for m in re.finditer(r'data-dns-tab="([^"]+)"', dns)] == ["server", "filter", "ddns"]
    and [m.group(1) for m in re.finditer(r'data-dns-panel="([^"]+)"', dns)] == ["server", "filter", "ddns"],
)
check(
    "DNS page includes server/filter/ddns partials",
    'include "dns_server_panel.html"' in dns
    and 'include "dnsfilter_panel.html"' in dns
    and 'include "ddns_panel.html"' in dns,
)
check("DNS tabs balanced", dns.count("<div") == dns.count("</div>"))

server = (templates / "dns_server_panel.html").read_text(encoding="utf-8")
check(
    "DNS-Server tab has upstreams, per-interface DNS + static DNS CRUD",
    "Globale DNS-Upstreams" in server and 'action="/interfaces/dns"' in server
    and "DNS-Server pro Interface" in server and 'action="/dns/interface"' in server
    and 'name="dns_enabled"' in server
    and "Statische DNS-Einträge" in server and 'action="/interfaces/dns-static/add"' in server
    and 'action="/interfaces/dns-static/update"' in server and 'action="/interfaces/dns-static/delete"' in server
    and 'href="/dns?tab=server&amp;edit_dns=' in server,
)
check("DNS-Server panel no longer links to Interfaces DHCP & DNS", 'href="/interfaces?tab=dns"' not in server)
check("DNS-Server template balanced", server.count("<section") == server.count("</section>") and server.count("<form") == server.count("</form>"))

interfaces = (templates / "interfaces.html").read_text(encoding="utf-8")
dhcp = (templates / "dhcp.html").read_text(encoding="utf-8")
dhcp_v4 = (templates / "dhcp_v4_panel.html").read_text(encoding="utf-8")
dhcp_static = (templates / "dhcp_static_panel.html").read_text(encoding="utf-8")
dhcp_ipv6 = (templates / "dhcp_ipv6_panel.html").read_text(encoding="utf-8")
dhcp_leases = (templates / "dhcp_leases_panel.html").read_text(encoding="utf-8")
check(
    "Interfaces page no longer embeds DNS/DHCP settings or forms",
    "Globale DNS-Upstreams" not in interfaces and "Statische DNS-Einträge" not in interfaces
    and 'data-net-tab="dns"' not in interfaces and 'data-net-panel="dns"' not in interfaces
    and 'name="dhcp_enabled"' not in interfaces and 'name="dns_enabled"' not in interfaces
    and 'action="/interfaces/dhcp-static/add"' not in interfaces
    and 'href="/dhcp"' in interfaces and 'href="/dns?tab=server"' in interfaces,
)
check(
    "DHCP page is separate with tabs for v4, IPv6, static leases and current leases",
    'data-dhcp-tabs' in dhcp
    and [m.group(1) for m in re.finditer(r'data-dhcp-tab="([^"]+)"', dhcp)] == ["v4", "ipv6", "static", "leases"]
    and [m.group(1) for m in re.finditer(r'data-dhcp-panel="([^"]+)"', dhcp)] == ["v4", "ipv6", "static", "leases"]
    and "DHCPv4-Server pro Interface" in dhcp_v4 and 'action="/dhcp/interface"' in dhcp_v4
    and "Statische DHCP-Leases" in dhcp_static and 'action="/dhcp/static/add"' in dhcp_static
    and "IPv6-Server (SLAAC / DHCPv6)" in dhcp_ipv6 and 'action="/dhcp/ipv6-server"' in dhcp_ipv6
    and "Aktuelle Leases" in dhcp_leases and "IPv4-Leases (dnsmasq)" in dhcp_leases
    and "IPv6-Leases (Kea DHCPv6)" in dhcp_leases,
)
check("DHCP partials are balanced", all(
    t.count("<section") == t.count("</section>") and t.count("<form") == t.count("</form>")
    for t in (dhcp, dhcp_v4, dhcp_static, dhcp_ipv6, dhcp_leases)
))
check("Interfaces templates balanced", interfaces.count("<section") == interfaces.count("</section>") and interfaces.count("<form") == interfaces.count("</form>"))

dnsfilter = (templates / "dnsfilter_panel.html").read_text(encoding="utf-8")
ddns = (templates / "ddns_panel.html").read_text(encoding="utf-8")
check(
    "DNS-Filter panel actions preserved",
    "DNS-Filter (dnsmasq)" in dnsfilter and 'action="/dnsfilter/settings"' in dnsfilter
    and 'action="/dnsfilter/custom/add"' in dnsfilter and 'action="/dnsfilter/update"' in dnsfilter
    and 'action="/dnsfilter/source/add"' in dnsfilter,
)
check(
    "Dynamic DNS panel actions preserved",
    "Dynamic DNS" in ddns and 'action="/ddns/run"' in ddns and 'action="/ddns/add"' in ddns
    and 'action="/ddns/update"' in ddns and 'action="/ddns/delete"' in ddns and 'action="/ddns/toggle"' in ddns,
)
check("Dynamic DNS edit link points to /dns?tab=ddns", 'href="/dns?tab=ddns&amp;edit=' in ddns and 'href="/ddns?edit=' not in ddns)
check("wrappers include panels", 'include "dnsfilter_panel.html"' in (templates / "dnsfilter.html").read_text(encoding="utf-8")
      and 'include "ddns_panel.html"' in (templates / "ddns.html").read_text(encoding="utf-8"))

app_js = (repo / "webgui" / "app" / "static" / "app.js").read_text(encoding="utf-8")
check("app.js handles DNS tabs", "data-dns-tabs" in app_js and "data-dns-tab" in app_js and "data-dns-panel" in app_js)
check("app.js keeps DDNS provider controls", "data-ddns-form" in app_js and "data-wg-peer-form" in app_js)

print()
if failures:
    print(f"FAILURES ({len(failures)}): " + "; ".join(failures))
    raise SystemExit(1)
print("All Phase 22 unit tests passed.")
