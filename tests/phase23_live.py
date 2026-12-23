"""Live test Phase 23: Scutarius branding, technical rename and unified add panels."""

from __future__ import annotations

import http.cookiejar
import os
import json
import re
import ssl
import subprocess
import urllib.parse
import urllib.request
from pathlib import Path

BASE = "https://192.168.56.10:8443"
USER = "admin"
PASSWORD = os.environ.get("SCUTARIUS_ADMIN_PASSWORD", "")
if not PASSWORD:
    raise SystemExit("SCUTARIUS_ADMIN_PASSWORD ist nicht gesetzt")
LEGACY = "fw" + "dash"
FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def run(cmd: list[str], check_rc: bool = True, timeout: int = 120) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check_rc and proc.returncode != 0:
        raise RuntimeError(f"{cmd}: rc={proc.returncode} out={proc.stdout} err={proc.stderr}")
    return proc


def sudo_read(path: str) -> str:
    return run(["sudo", "-n", "cat", path]).stdout


class Gui:
    def __init__(self) -> None:
        self.jar = http.cookiejar.CookieJar()
        context = ssl._create_unverified_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context),
            urllib.request.HTTPCookieProcessor(self.jar),
        )
        self.csrf = ""

    def get(self, path: str) -> tuple[str, str]:
        with self.opener.open(BASE + path, timeout=120) as resp:
            return resp.geturl(), resp.read().decode("utf-8")

    def post(self, path: str, data: list[tuple[str, str]]) -> tuple[str, str]:
        body = urllib.parse.urlencode(data).encode("utf-8")
        req = urllib.request.Request(
            BASE + path,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with self.opener.open(req, timeout=120) as resp:
            return resp.geturl(), resp.read().decode("utf-8")

    def login(self) -> None:
        final, _ = self.post("/login", [("username", USER), ("password", PASSWORD)])
        assert "/login" not in final, f"login failed: {final}"
        _, html = self.get("/")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)


def add_blocks(html: str) -> list[tuple[str, str]]:
    return re.findall(r'<details class="add-rule"([^>]*)>(.*?)</details>', html, re.S)


def main() -> int:
    # ---------------------------------------------------------- Login-Branding
    gui = Gui()
    _, login_html = gui.get("/login")
    check(
        "Login zeigt Logo S, Hostname, Scutarius by Inboxes und 0.8.25",
        '<div class="brand-mark big">S</div>' in login_html
        and "<h1>fw01</h1>" in login_html
        and "Scutarius by Inboxes" in login_html
        and "0.8.25" in login_html
        and "Router" not in login_html
        and "Firewall · VPN · IDS/IPS" not in login_html
        and LEGACY not in login_html.lower(),
    )
    gui.login()
    _, dash_html = gui.get("/")
    check(
        "Sidebar zeigt Logo S, Hostname, Produktzeile und Version",
        '<div class="brand-mark">S</div>' in dash_html
        and '<div class="brand-name">fw01</div>' in dash_html
        and '<div class="brand-sub">Scutarius by Inboxes</div>' in dash_html
        and '<div class="brand-version">0.8.25</div>' in dash_html,
    )
    check(
        "Dashboard ohne alte Tagline/Phasenfooter/Altbrand",
        "Router · Firewall · VPN" not in dash_html
        and "Phase 13" not in dash_html
        and "Scutarius by Inboxes · 0.8.25" in dash_html
        and LEGACY not in dash_html.lower(),
    )

    # ------------------------------------------------------- technische Migration
    check(
        "WebGUI-Dienst scutarius aktiv und enabled",
        run(["systemctl", "is-active", "scutarius"], check_rc=False).stdout.strip() == "active"
        and run(["systemctl", "is-enabled", "scutarius"], check_rc=False).stdout.strip() == "enabled",
    )
    check(
        "Root-Helfer /usr/local/sbin/scutarius-root installiert",
        Path("/usr/local/sbin/scutarius-root").is_file()
        and run(["test", "-x", "/usr/local/sbin/scutarius-root"], check_rc=False).returncode == 0,
    )
    old_systemd = list(Path("/etc/systemd/system").glob(LEGACY + "*"))
    old_timers = list(Path("/etc/systemd/system/timers.target.wants").glob(LEGACY + "*"))
    old_units_active = run(["systemctl", "is-active", LEGACY + ".service"], check_rc=False).stdout.strip()
    check(
        "Alte Branding-Pfade, Benutzer, Gruppe und Units entfernt",
        not Path(f"/etc/{LEGACY}").exists()
        and not Path(f"/opt/{LEGACY}").exists()
        and not Path(f"/var/log/{LEGACY}").exists()
        and not Path(f"/usr/local/sbin/{LEGACY}-root").exists()
        and run(["getent", "passwd", LEGACY], check_rc=False).returncode != 0
        and run(["getent", "group", LEGACY], check_rc=False).returncode != 0
        and not old_systemd and not old_timers and old_units_active != "active",
        f"systemd={old_systemd} timers={old_timers} active={old_units_active}",
    )
    check(
        "Neue Verzeichnisse/Rechte und PKI-Schutz",
        run(["sudo", "-n", "stat", "-c", "%a %U:%G", "/etc/scutarius"]).stdout.strip() == "750 scutarius:scutarius"
        and run(["sudo", "-n", "stat", "-c", "%a %U:%G", "/etc/scutarius/pki/ca/ca.key"]).stdout.strip() == "600 root:root"
        and run(["sudo", "-n", "stat", "-c", "%a %U:%G", "/var/log/scutarius"]).stdout.strip() == "750 root:scutarius",
    )
    ca_conf = sudo_read("/etc/scutarius/pki/ca/ca.cnf")
    check(
        "CA-Konfiguration nutzt neue Pfade ohne Altbrand",
        "/etc/scutarius/pki" in ca_conf and LEGACY not in ca_conf.lower(),
    )
    schema = json.loads(sudo_read("/etc/scutarius/schema.json"))
    multiwan = json.loads(sudo_read("/etc/scutarius/multiwan.json"))
    wireguard = json.loads(sudo_read("/etc/scutarius/wireguard.json"))
    ipsec_profiles = json.loads(sudo_read("/etc/scutarius/ipsec-profiles.json"))
    provider_names = sorted(str(p.get("name")) for p in multiwan.get("providers", []))
    peer_names = [str(p.get("name")) for p in wireguard.get("peers", [])]
    check(
        "Bestandsdaten nach Migration erhalten (Schema, Multi-WAN, WireGuard, IPsec)",
        schema.get("version", 0) >= 21
        and provider_names == ["Test2", "tesr"]
        and wireguard.get("version") == 2
        and "Christian" in peer_names
        and len(ipsec_profiles.get("proposals", [])) == 6
        and len(ipsec_profiles.get("profiles", [])) == 3,
        f"schema={schema.get('version')} providers={provider_names} peers={peer_names}",
    )
    check(
        "Kern-State-Dateien und Dienste weiter vorhanden",
        all(
            run(["sudo", "-n", "test", "-f", f"/etc/scutarius/{name}"], check_rc=False).returncode == 0
            for name in ("users.json", "interfaces.json", "dns-filter.json", "ddns.json", "tls/cert.pem")
        )
        and all(
            run(["systemctl", "is-active", unit], check_rc=False).stdout.strip() == "active"
            for unit in ("nftables", "dnsmasq", "scutarius-ddns.timer", "scutarius-multiwan.timer", "scutarius-netwatch.timer")
        ),
    )

    # ---------------------------------------------------------- Listen-Ansichten
    page_markers = {
        "/interfaces": ["/interfaces/add", "/interfaces/vrrp/add", "/interfaces/zone/add"],
        "/dhcp": ["/dhcp/static/add"],
        "/blocklists": ["/blocklists/add"],
        "/firewall": ["/firewall/chain/add", "/firewall/filter/add", "/firewall/nat/srcnat/add", "/firewall/nat/dstnat/add", "/firewall/lists/add"],
        "/routing": ["/routing/static/add", "/routing/kernel/add", "/routing/prefix-list/add", "/routing/policy/add"],
        "/multiwan": ["/multiwan/provider/add"],
        "/dns": ["/interfaces/dns-static/add", "/dnsfilter/custom/add", "/dnsfilter/source/add", "/ddns/add"],
        "/qos": ["/qos/interface/add"],
        "/wireguard": ["/wireguard/interface/add", "/wireguard/add"],
        "/ipsec": ["/ipsec/s2s/add", "/ipsec/proposals/add", "/ipsec/profiles/add"],
        "/openconnect": ["/openconnect/users", "/openconnect/groups/add", "/openconnect/ldap/users/add", "/openconnect/radius/users/add", "/openconnect/totp/add"],
        "/ids": ["/ids/rules/add"],
        "/diagnose": ["/diagnose/netwatch/add"],
        "/scripts": ["/scripts/script/add"],
        "/system": ["/system/users/add", "/system/certificates/generate", "/system/certificates/import", "/system/pki/issue"],
    }
    pages: dict[str, str] = {}
    for path, markers in page_markers.items():
        _, html = gui.get(path)
        pages[path] = html
        blocks = add_blocks(html)
        closed = all("open" not in attrs for attrs, _body in blocks)
        uniform = all(
            '<summary class="btn primary">+ Hinzufügen</summary>' in body and "<form" in body
            for _attrs, body in blocks
        )
        check(
            f"{path}: Add-Panels vorhanden, standardmäßig geschlossen und einheitlich",
            bool(blocks) and closed and uniform,
            f"blocks={len(blocks)} closed={closed} uniform={uniform}",
        )
        missing = [m for m in markers if not any(m in body for _attrs, body in blocks)]
        check(f"{path}: erwartete Anlegeformulare in Add-Panels", not missing, f"fehlend={missing}")
        if path == "/dns":
            custom_blocks = sum(1 for _a, b in blocks if "/dnsfilter/custom/add" in b)
            check("DNS: Custom-Block/Allow haben je ein Add-Panel", custom_blocks == 2, str(custom_blocks))

    check("Keine modalen Dialoge mehr auf den Seiten", not any("<dialog" in html for html in pages.values()))
    check(
        "Interfaces: Add-Panel mit Typauswahl statt Dialog",
        'id="add-iface-panel"' in pages["/interfaces"]
        and 'data-add-chooser' in pages["/interfaces"]
        and 'id="open-add-iface"' not in pages["/interfaces"],
    )
    check(
        "Zertifikate: Add-Panel mit Typauswahl statt Dialog",
        'id="add-cert-panel"' in pages["/system"]
        and 'data-cert-chooser' in pages["/system"]
        and 'data-cert-open="selfsigned"' in pages["/system"]
        and 'data-cert-open="own"' in pages["/system"],
    )
    _, app_js = gui.get("/static/app.js")
    check(
        "Ausgeliefertes app.js steuert die neuen Add-Panels",
        'getElementById("add-iface-panel")' in app_js
        and 'getElementById("add-cert-panel")' in app_js
        and "add-iface-dialog" not in app_js
        and "add-cert-dialog" not in app_js,
    )

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 23 live tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
