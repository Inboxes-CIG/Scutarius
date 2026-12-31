"""Phase 23 unit tests: Scutarius branding, technical rename and unified add panels."""

from __future__ import annotations

import re
import sys
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
legacy = "fw" + "dash"
failures: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(name)


# ------------------------------------------------------------------- branding
sys.path.insert(0, str(repo / "webgui" / "app"))
import config  # noqa: E402

check("Produktname Scutarius", config.PRODUCT_NAME == "Scutarius")
check("Hersteller Inboxes", config.PRODUCT_VENDOR == "Inboxes")
check("Versionsanzeige 0.8.56", config.PRODUCT_VERSION == "0.8.56")
check("Technischer State-Pfad /etc/scutarius", config.STATE_DIR.as_posix() == "/etc/scutarius")
check("Technischer Root-Helfer scutarius-root", config.ROOT_HELPER == "/usr/local/sbin/scutarius-root")
check("Dienstname im Service-Modell", "scutarius" in config.SERVICES)

base = (repo / "webgui" / "app" / "templates" / "base.html").read_text(encoding="utf-8")
login = (repo / "webgui" / "app" / "templates" / "login.html").read_text(encoding="utf-8")
main_py = (repo / "webgui" / "app" / "main.py").read_text(encoding="utf-8")
check(
    "Sidebar: Logo S, Hostname, Scutarius by Inboxes, Version",
    '<div class="brand-mark">S</div>' in base
    and '<div class="brand-name">{{ cfg.site_name }}</div>' in base
    and "{{ product_name }} by {{ product_vendor }}" in base
    and '<div class="brand-version">{{ product_version }}</div>' in base,
)
check(
    "Sidebar: alte Tagline, Phasen-Footer und LAN/VPN-WebGUI-Hinweis entfernt",
    "Router · Firewall · VPN" not in base
    and "Phase 13" not in base
    and "WebGUI nur im LAN/VPN erreichbar" not in base,
)
check(
    "Login: Logo S, Produktzeile und Version",
    '<div class="brand-mark big">S</div>' in login
    and "{{ product_name }} by {{ product_vendor }} · {{ product_version }}" in login
    and "Firewall · VPN · IDS/IPS" not in login,
)
check(
    "Main stellt Produkt-Konstanten allen Templates bereit",
    "product_name=appconfig.PRODUCT_NAME" in main_py
    and "product_vendor=appconfig.PRODUCT_VENDOR" in main_py
    and "product_version=appconfig.PRODUCT_VERSION" in main_py,
)

# ---------------------------------------------------------- technical rename
check(
    "Root-Helfer umbenannt",
    all((repo / "provision" / "helper" / f"scutarius-{n}").is_file() for n in ("root", "serve", "vpn-auth", "ctl", "netrollback")),
)
check(
    "Systemd- und Konfigurationsdateien umbenannt",
    (repo / "provision" / "systemd" / "scutarius.service").is_file()
    and (repo / "provision" / "fail2ban" / "scutarius.conf").is_file()
    and (repo / "provision" / "logrotate" / "scutarius").is_file(),
)
check(
    "Keine alten Dateinamen im Provisioning",
    not any(legacy in p.name.lower() for p in (repo / "provision").rglob("*")),
)
scan_dirs = [repo / "webgui", repo / "provision", repo / "tests", repo / "scripts", repo / "docs"]
scan_files = [repo / "README.md"]
legacy_hits: list[str] = []
for root in scan_dirs:
    for p in root.rglob("*"):
        if p.is_file() and p.suffix.lower() not in {".png", ".svg", ".gz", ".pyc", ".iso", ".deb"}:
            scan_files.append(p)
for p in scan_files:
    if not p.exists() or "__pycache__" in p.parts:
        continue
    data = p.read_bytes()
    if b"\x00" in data:
        continue
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        continue
    if legacy in text.lower():
        legacy_hits.append(str(p.relative_to(repo)))
check("Keine alten Branding-Namen mehr im Quellbaum", not legacy_hits, ", ".join(legacy_hits[:5]))
check(
    "Session-Cookie umbenannt",
    'scutarius_session' in main_py and 'scutarius_session' in (repo / "tests" / "app_smoke.py").read_text(encoding="utf-8"),
)

# --------------------------------------------------------- unified add panels
templates = {p.name: p.read_text(encoding="utf-8") for p in (repo / "webgui" / "app" / "templates").glob("*.html")}
all_html = "\n".join(templates.values())
check("Native Dialoge statt alter Overlay-Dialoge in Templates", "<dialog" in all_html and '<div class="modal"' not in all_html)
blocks_by_file: dict[str, list[str]] = {}
good_edit_attrs = re.compile(r"\{% if edit_[a-z_]+ %\}open\{% endif %\}")
bad_open: list[str] = []
bad_condition: list[str] = []
bad_summary: list[str] = []
bad_form: list[str] = []
total_blocks = 0
for name, text in templates.items():
    blocks = re.findall(r'<details class="add-rule"([^>]*)>(.*?)</details>', text, re.S)
    if blocks:
        blocks_by_file[name] = [body for _attrs, body in blocks]
    for attrs, body in blocks:
        total_blocks += 1
        stripped = attrs.strip()
        if "open" in attrs and not good_edit_attrs.fullmatch(stripped):
            bad_open.append(name)
        if "not " in attrs:
            bad_condition.append(name)
        if '<summary class="btn primary">+ Hinzufügen</summary>' not in body:
            bad_summary.append(name)
        if "<form" not in body:
            bad_form.append(name)
check("Alle Add-Panels standardmäßig geschlossen", not bad_open and not bad_condition, str(bad_open + bad_condition))
check("Alle Add-Panels haben einheitlichen Button + Hinzufügen", not bad_summary, str(bad_summary))
check("Alle Add-Panels enthalten ein Formular", not bad_form, str(bad_form))
check("Alle migrierten Seiten nutzen Dialoge/Drawer statt Add-Panels", total_blocks == 0, f"verbleibend={total_blocks}")
check(
    "Alle Anlegeformulare sind weiterhin in nativen Dialogen/Drawern erreichbar",
    all(marker in templates["interfaces.html"] for marker in ("/interfaces/add", "/interfaces/vrrp/add", "/interfaces/zone/add"))
    and all(marker in templates["openconnect.html"] for marker in ("/openconnect/groups/filter/add", "/openconnect/ldap/users/add", "/openconnect/radius/users/add", "/openconnect/totp/add"))
    and all(marker in templates["routing.html"] for marker in ("/routing/bgp/neighbor/add", "/routing/bgp/network/add", "/routing/bgp/redistribute/add", "/routing/ospf/network/add", "/routing/ospf/redistribute/add", "/routing/ospf6/interface/add", "/routing/ospf6/redistribute/add", "/routing/static/add", "/routing/kernel/add", "/routing/prefix-list/add", "/routing/community-list/add", "/routing/route-map/add", "/routing/route-map/seq/add", "'/routing/policy/add'"))
    and all(marker in templates["system.html"] for marker in ("/system/users/add", "/system/certificates/generate", "/system/certificates/import", "/system/pki/ca", "/system/pki/issue"))
    and all(marker in templates["scripts.html"] for marker in ("/scripts/script/add", "/scripts/job/add"))
    and all(marker in templates["diagnose.html"] for marker in ('"/diagnose/netwatch/add"',))
    and all(marker in templates["dhcp_static_panel.html"] for marker in ("/dhcp/static/add",))
    and all(marker in templates["ddns_panel.html"] for marker in ("/ddns/add",))
    and all(marker in templates["dns_server_panel.html"] for marker in ("/interfaces/dns-static/add",))
    and all(marker in templates["dnsfilter_panel.html"] for marker in ("/dnsfilter/custom/add", "/dnsfilter/source/add")),
)
check(
    "DNS-Filter hat zwei Custom-Dialoge (Block + Allow)",
    "dnsfilter_panel.html" not in blocks_by_file
    and templates["dnsfilter_panel.html"].count('action="/dnsfilter/custom/add"') == 2
    and "ui.dialog('dnsfilter-block-add'" in templates["dnsfilter_panel.html"]
    and "ui.dialog('dnsfilter-allow-add'" in templates["dnsfilter_panel.html"],
)
check(
    "Konsolidierte Seiten nutzen native Dialoge/Drawer statt Add-Panels",
    "blocklists.html" not in blocks_by_file
    and "multiwan.html" not in blocks_by_file
    and "qos.html" not in blocks_by_file
    and "wireguard.html" not in blocks_by_file
    and "ipsec.html" not in blocks_by_file
    and "dhcp_static_panel.html" not in blocks_by_file
    and "dns_server_panel.html" not in blocks_by_file
    and "dnsfilter_panel.html" not in blocks_by_file
    and "ddns_panel.html" not in blocks_by_file
    and "scripts.html" not in blocks_by_file
    and "diagnose.html" not in blocks_by_file
    and "ui.drawer('script-add'" in templates["scripts.html"]
    and "ui.drawer('job-add'" in templates["scripts.html"]
    and "ui.drawer('netwatch-add'" in templates["diagnose.html"]
    and "ui.dialog('dhcp-static-add'" in templates["dhcp_static_panel.html"]
    and "ui.dialog('dns-static-add'" in templates["dns_server_panel.html"]
    and "ui.drawer('ddns-add'" in templates["ddns_panel.html"]
    and "ui.drawer('iface-add'" in templates["wireguard.html"]
    and "ui.drawer('peer-add'" in templates["wireguard.html"]
    and "ui.drawer('s2s-add'" in templates["ipsec.html"]
    and "ui.dialog('proposal-add'" in templates["ipsec.html"]
    and "ui.drawer('profile-add'" in templates["ipsec.html"]
    and "ui.dialog('bl-add'" in templates["blocklists.html"]
    and 'action="/blocklists/add"' in templates["blocklists.html"]
    and "ui.drawer('provider-add'" in templates["multiwan.html"]
    and "ui.drawer('edit-provider'" in templates["multiwan.html"]
    and "'/multiwan/provider/add'" in templates["multiwan.html"]
    and "ui.dialog('qos-add'" in templates["qos.html"]
    and "ui.drawer('class-add'" in templates["qos.html"]
    and "ui.drawer('edit-class'" in templates["qos.html"]
    and 'action="/qos/interface/add"' in templates["qos.html"]
    and 'action="/qos/class/add"' in templates["qos.html"],
)

interfaces_html = templates["interfaces.html"]
check(
    "Interfaces: nativer Add-Drawer mit Typauswahl",
    "ui.drawer('add-iface-panel'" in interfaces_html
    and "data-add-chooser" in interfaces_html
    and interfaces_html.count("data-add-form=") >= 5
    and "ui.drawer('vrrp-add'" in interfaces_html
    and "ui.dialog('zone-add'" in interfaces_html,
)
system_html = templates["system.html"]
check(
    "Zertifikate: nativer Add-Drawer mit Typauswahl",
    "ui.drawer('add-cert-panel'" in system_html
    and "data-cert-chooser" in system_html
    and 'data-cert-open="selfsigned"' in system_html
    and 'data-cert-open="own"' in system_html
    and system_html.count("data-cert-form=") == 2,
)
app_js = (repo / "webgui" / "app" / "static" / "app.js").read_text(encoding="utf-8")
check(
    "app.js steuert beide Add-Panels",
    'getElementById("add-iface-panel")' in app_js
    and 'getElementById("add-cert-panel")' in app_js
    and "add-iface-dialog" not in app_js
    and "add-cert-dialog" not in app_js,
)

print()
if failures:
    print(f"FAILURES ({len(failures)}): " + "; ".join(failures))
    raise SystemExit(1)
print("All Phase 23 unit tests passed.")
