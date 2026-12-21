"""Live test Phase 22: consolidated DNS menu (server/filter/ddns), redirects, CSRF.

Runs on fw01 against https://192.168.56.10:8443 and restores the initial
interfaces.json after exercising the relocated static DNS/upstream forms.
"""

from __future__ import annotations

import base64
import http.cookiejar
import os
import json
import re
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request

BASE = "https://192.168.56.10:8443"
USER = "admin"
PASSWORD = os.environ.get("SCUTARIUS_ADMIN_PASSWORD", "")
if not PASSWORD:
    raise SystemExit("SCUTARIUS_ADMIN_PASSWORD ist nicht gesetzt")
INTERFACES_FILE = "/etc/scutarius/interfaces.json"
FILTER_FILE = "/etc/scutarius/dns-filter.json"
DDNS_FILE = "/etc/scutarius/ddns.json"
FAILURES: list[str] = []
INITIAL: dict[str, str] = {}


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


def sudo_write(path: str, text: str) -> None:
    data = base64.b64encode(text.encode("utf-8")).decode("ascii")
    run([
        "sudo", "-n", "bash", "-c",
        f"printf '%s' '{data}' | base64 -d > {path} && chown scutarius:scutarius {path} && chmod 600 {path}",
    ])


def helper(action: str, timeout: int = 60) -> dict:
    proc = run(["sudo", "-n", "/usr/local/sbin/scutarius-root", action], check_rc=False, timeout=timeout)
    try:
        data = json.loads(proc.stdout or "{}")
    except ValueError as exc:
        raise RuntimeError(f"helper {action}: invalid JSON {proc.stdout[:200]} {proc.stderr[:200]}") from exc
    if proc.returncode != 0 or data.get("ok") is False:
        raise RuntimeError(f"helper {action} failed: {data.get('error') or data}")
    return data


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Gui:
    def __init__(self) -> None:
        self.jar = http.cookiejar.CookieJar()
        context = ssl._create_unverified_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context),
            urllib.request.HTTPCookieProcessor(self.jar),
        )
        self.raw_opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context),
            urllib.request.HTTPCookieProcessor(self.jar),
            NoRedirect(),
        )
        self.csrf = ""

    def get(self, path: str) -> tuple[str, str]:
        with self.opener.open(BASE + path, timeout=120) as resp:
            return resp.geturl(), resp.read().decode("utf-8")

    def raw_get(self, path: str) -> tuple[int, str]:
        try:
            with self.raw_opener.open(BASE + path, timeout=60) as resp:
                return resp.status, resp.headers.get("Location", "")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers.get("Location", "")

    def post(self, path: str, data: list[tuple[str, str]]) -> tuple[str, dict, str]:
        body = urllib.parse.urlencode(data).encode("utf-8")
        req = urllib.request.Request(
            BASE + path,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with self.opener.open(req, timeout=180) as resp:
            final = resp.geturl()
            return final, urllib.parse.parse_qs(urllib.parse.urlsplit(final).query), resp.read().decode("utf-8")

    def login(self) -> None:
        final, _, _ = self.post("/login", [("username", USER), ("password", PASSWORD)])
        assert "/login" not in final, f"login failed: {final}"
        _, html = self.get("/dns")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def submit(self, path: str, fields: dict[str, str]) -> tuple[str, dict, str]:
        return self.post(path, [("csrf", self.csrf)] + list(fields.items()))


def url_has_tab(url: str, path: str, tab: str) -> bool:
    parts = urllib.parse.urlsplit(url)
    return parts.path == path and urllib.parse.parse_qs(parts.query).get("tab") == [tab]


def panel_hidden(html: str, name: str) -> bool:
    match = re.search(rf'<div data-dns-panel="{name}"([^>]*)>', html)
    assert match, f"panel {name} missing"
    return "hidden" in match.group(1)


def cleanup() -> None:
    if not INITIAL.get("interfaces"):
        return
    try:
        sudo_write(INTERFACES_FILE, INITIAL["interfaces"])
        helper("interfaces-status")
        print("Restored initial interfaces.json for Phase 22")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN Phase 22 cleanup failed: {exc}")


def main() -> int:
    INITIAL["interfaces"] = sudo_read(INTERFACES_FILE)
    INITIAL["filter"] = sudo_read(FILTER_FILE)
    INITIAL["ddns"] = sudo_read(DDNS_FILE)
    schema = json.loads(sudo_read("/etc/scutarius/schema.json"))
    check("Ausgangszustand: Schema v21, Dienste aktiv",
          schema.get("version", 0) >= 21
          and run(["systemctl", "is-active", "scutarius", "dnsmasq"], check_rc=False).stdout.split() == ["active", "active"])

    gui = Gui()
    gui.login()
    try:
        # ----------------------------------------------------- unified DNS page
        _, html = gui.get("/dns")
        check(
            "DNS-Menuepunkt ist einziger aktiver DNS-Eintrag",
            'class="active" href="/dns"' in html
            and 'href="/ddns"' not in html
            and 'href="/dnsfilter"' not in html
            and ">DNS</a>" in html,
        )
        check(
            "DNS-Seite hat drei Tabs in Reihenfolge",
            re.findall(r'data-dns-tab="([^"]+)"', html) == ["server", "filter", "ddns"],
        )
        check(
            "Standard-Tab DNS-Server sichtbar, andere verborgen",
            not panel_hidden(html, "server")
            and panel_hidden(html, "filter")
            and panel_hidden(html, "ddns"),
        )
        check(
            "DNS-Server-Inhalte + Per-Interface-DNS, Static-DNS- und Upstream-Formulare vorhanden",
            "DNS-Server (dnsmasq)" in html
            and "Globale DNS-Upstreams" in html
            and "DNS-Server pro Interface" in html
            and 'action="/dns/interface"' in html
            and 'action="/interfaces/dns"' in html
            and "Statische DNS-Einträge" in html
            and 'action="/interfaces/dns-static/add"' in html
            and "flash err" not in html,
        )
        check(
            "Alle drei Panels sind im gemeinsamen DOM enthalten",
            "DNS-Filter (dnsmasq)" in html and "Dynamic DNS" in html
            and 'action="/dnsfilter/settings"' in html and 'action="/ddns/add"' in html,
        )

        _, fhtml = gui.get("/dns?tab=filter")
        check(
            "Tab filter zeigt Filter-Panel und blendet Server/DDNS aus",
            panel_hidden(fhtml, "server") and not panel_hidden(fhtml, "filter")
            and panel_hidden(fhtml, "ddns")
            and re.search(r'class="tab active"[^>]*data-dns-tab="filter"', fhtml) is not None,
        )
        _, dhtml = gui.get("/dns?tab=ddns")
        check(
            "Tab ddns zeigt Dynamic-DNS-Panel und blendet andere aus",
            panel_hidden(dhtml, "server") and panel_hidden(dhtml, "filter")
            and not panel_hidden(dhtml, "ddns")
            and re.search(r'class="tab active"[^>]*data-dns-tab="ddns"', dhtml) is not None
            and "scutarius-ddns.timer" in dhtml,
        )
        _, shtml = gui.get("/dns?tab=bogus")
        check("Unbekannter DNS-Tab faellt auf Server zurueck",
              not panel_hidden(shtml, "server") and panel_hidden(shtml, "filter"))

        # ---------------------------------------------------------- old routes
        code, location = gui.raw_get("/dnsfilter")
        check("Alt-URL /dnsfilter leitet 303 auf /dns?tab=filter um",
              code == 303 and location == "/dns?tab=filter", f"{code} {location}")
        code, location = gui.raw_get("/ddns")
        check("Alt-URL /ddns leitet 303 auf /dns?tab=ddns um",
              code == 303 and location == "/dns?tab=ddns", f"{code} {location}")
        code, location = gui.raw_get("/ddns?edit=p22-missing")
        check("Alt-URL /ddns erhaelt Query-Parameter",
              code == 303 and location == "/dns?tab=ddns&edit=p22-missing", f"{code} {location}")
        final, fetched = gui.get("/dnsfilter")
        check("Alt-URL /dnsfilter rendert nach Redirect die DNS-Filter-Seite",
              final.endswith("/dns?tab=filter") and "DNS-Filter (dnsmasq)" in fetched)
        final, fetched = gui.get("/ddns")
        check("Alt-URL /ddns rendert nach Redirect die Dynamic-DNS-Seite",
              final.endswith("/dns?tab=ddns") and "Dynamic DNS" in fetched)

        code, location = gui.raw_get("/interfaces?tab=dns")
        check(
            "Alt-URL /interfaces?tab=dns leitet 303 auf /dhcp um",
            code == 303 and location == "/dhcp",
            f"{code} {location}",
        )
        final, legacy = gui.get("/interfaces?tab=dns")
        check(
            "DHCP-Seite bleibt funktional ohne doppelte DNS-Formulare",
            final.endswith("/dhcp")
            and "DHCPv4-Server pro Interface" in legacy
            and "Statische DHCP-Leases" in legacy
            and "IPv6-Server (SLAAC / DHCPv6)" in legacy
            and "Aktuelle Leases" in legacy
            and 'action="/interfaces/dns"' not in legacy
            and 'action="/interfaces/dns-static/add"' not in legacy
            and 'href="/dns"' in legacy,
        )

        # ----------------------------------------------------- static DNS CRUD
        test_name = "p22-static.lab"
        final, query, page = gui.submit(
            "/interfaces/dns-static/add",
            {"name": test_name, "type": "A", "value": "192.168.56.222"},
        )
        state = json.loads(sudo_read(INTERFACES_FILE))
        entry = next((e for e in state.get("dns_static", []) if e.get("name") == test_name), None)
        check(
            "Static-DNS anlegen leitet auf DNS-Server-Tab um",
            url_has_tab(final, "/dns", "server") and bool(query.get("ok"))
            and test_name in page and panel_hidden(page, "filter") and not panel_hidden(page, "server"),
            f"{final} {query}",
        )
        check("Static-DNS-Eintrag im State", entry is not None and entry.get("value") == "192.168.56.222", str(entry))
        assert entry is not None
        final, page = gui.get(f"/dns?tab=server&edit_dns={urllib.parse.quote(entry['id'])}")
        check(
            "Bearbeiten-Link oeffnet Static-DNS-Dialog auf Server-Tab",
            'id="edit-dns"' in page and test_name in page
            and 'action="/interfaces/dns-static/update"' in page,
        )
        final, query, page = gui.submit(
            "/interfaces/dns-static/update",
            {"id": entry["id"], "name": "p22-static-b.lab", "type": "AAAA", "value": "fd00:88::222"},
        )
        state = json.loads(sudo_read(INTERFACES_FILE))
        updated = next((e for e in state.get("dns_static", []) if e.get("id") == entry["id"]), None)
        check(
            "Static-DNS bearbeiten funktioniert und leitet auf DNS-Server-Tab",
            url_has_tab(final, "/dns", "server") and bool(query.get("ok"))
            and updated is not None and updated.get("name") == "p22-static-b.lab"
            and updated.get("type") == "AAAA" and updated.get("value") == "fd00:88::222"
            and "p22-static-b.lab" in page,
            str(updated),
        )
        final, query, page = gui.submit("/interfaces/dns-static/delete", {"id": entry["id"]})
        state = json.loads(sudo_read(INTERFACES_FILE))
        check(
            "Static-DNS loeschen funktioniert und leitet auf DNS-Server-Tab",
            url_has_tab(final, "/dns", "server") and bool(query.get("ok"))
            and all(e.get("id") != entry["id"] for e in state.get("dns_static", []))
            and test_name not in page,
        )

        # Upstreams form submits through the consolidated page and redirects to server tab.
        upstream = state.get("dns", {}).get("upstream") or ["1.1.1.1", "9.9.9.9"]
        final, query, page = gui.submit("/interfaces/dns", {"upstream": ", ".join(upstream)})
        check(
            "DNS-Upstream-Formular speichert und leitet auf DNS-Server-Tab",
            url_has_tab(final, "/dns", "server") and bool(query.get("ok"))
            and "DNS-Upstreams gespeichert" in query.get("ok", [""])[0]
            and "flash err" not in page,
            f"{final} {query}",
        )

        # ------------------------------------------------------ CSRF / guards
        before_i, before_f, before_d = (
            sudo_read(INTERFACES_FILE), sudo_read(FILTER_FILE), sudo_read(DDNS_FILE)
        )
        for path, target, fields, label in (
            ("/interfaces/dns", "/dns?tab=server", {"upstream": "203.0.113.53"}, "DNS-Upstream"),
            ("/dnsfilter/settings", "/dns?tab=filter", {"enabled": "on", "mode": "drop"}, "DNS-Filter"),
            ("/ddns/add", "/dns?tab=ddns", {"name": "p22-bad", "provider": "custom"}, "Dynamic DNS"),
        ):
            final, query, _ = gui.post(path, [("csrf", "invalid")] + list(fields.items()))
            check(
                f"{label}: ungueltiges CSRF wird abgelehnt und auf DNS-Tab umgeleitet",
                urllib.parse.urlsplit(final).path == target.split("?")[0]
                and query.get("tab") == [target.split("tab=")[1]]
                and "CSRF" in query.get("err", [""])[0],
                f"{final} {query}",
            )
        check(
            "Abgelehnte CSRF-POSTs veraendern keinen State",
            sudo_read(INTERFACES_FILE) == before_i
            and sudo_read(FILTER_FILE) == before_f
            and sudo_read(DDNS_FILE) == before_d,
        )

        # Final legacy GETs still work after mutations.
        _, ok_filter = gui.get("/dns?tab=filter")
        _, ok_ddns = gui.get("/dns?tab=ddns")
        check(
            "DNS-Seite nach Formular-Tests fehlerfrei",
            "flash err" not in ok_filter and "flash err" not in ok_ddns
            and "DNS-Filter (dnsmasq)" in ok_filter and "Dynamic DNS" in ok_ddns,
        )
    finally:
        cleanup()

    restored = sudo_read(INTERFACES_FILE)
    check("interfaces.json exakt wie vor Phase 22", restored == INITIAL["interfaces"])
    check("DNS-Filter-State unveraendert", sudo_read(FILTER_FILE) == INITIAL["filter"])
    check("DDNS-State unveraendert", sudo_read(DDNS_FILE) == INITIAL["ddns"])
    check("dnsmasq am Ende aktiv", run(["systemctl", "is-active", "dnsmasq"], check_rc=False).stdout.strip() == "active")

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 22 live tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
