"""Live test Phase 18: Dynamic DNS page, CRUD, updates, provider formats, timer."""

from __future__ import annotations

import base64
import http.cookiejar
import http.server
import os
import json
import re
import ssl
import subprocess
import threading
import time
import urllib.parse
import urllib.request

BASE = "https://192.168.56.10:8443"
USER = "admin"
PASSWORD = os.environ.get("SCUTARIUS_ADMIN_PASSWORD", "")
if not PASSWORD:
    raise SystemExit("SCUTARIUS_ADMIN_PASSWORD ist nicht gesetzt")
DDNS_FILE = "/etc/scutarius/ddns.json"
DDNS_RUNTIME = "/run/scutarius-ddns-state.json"
FAILURES: list[str] = []
INITIAL: dict = {}
REQUESTS: list[dict] = []
SERVER: http.server.ThreadingHTTPServer | None = None
BASE_URL = ""


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def run(cmd: list[str], check_rc: bool = True, timeout: int = 180, input_text: str | None = None) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        input=input_text if input_text is not None else "",
    )
    if check_rc and proc.returncode != 0:
        raise RuntimeError(f"{cmd}: rc={proc.returncode} out={proc.stdout} err={proc.stderr}")
    return proc


def sudo_read(path: str) -> str:
    return run(["sudo", "-n", "cat", path]).stdout


def sudo_write(path: str, text: str, mode: str = "600", owner: str = "scutarius:scutarius") -> None:
    data = base64.b64encode(text.encode("utf-8")).decode("ascii")
    run(
        [
            "sudo", "-n", "bash", "-c",
            f"printf '%s' '{data}' | base64 -d > {path} && chown {owner} {path} && chmod {mode} {path}",
        ]
    )


def helper(action: str, payload: str = "{}", timeout: int = 120) -> dict:
    proc = run(
        ["sudo", "-n", "/usr/local/sbin/scutarius-root", action],
        check_rc=False,
        timeout=timeout,
        input_text=payload,
    )
    try:
        data = json.loads(proc.stdout or "{}")
    except ValueError as exc:
        raise RuntimeError(f"helper {action}: invalid JSON: {proc.stdout[:300]} {proc.stderr[:300]}") from exc
    if proc.returncode != 0 or data.get("ok") is False:
        raise RuntimeError(f"helper {action} failed rc={proc.returncode}: {data.get('error') or data}")
    return data


def ddns_state() -> dict:
    return json.loads(sudo_read(DDNS_FILE))


def find_entry(name: str) -> dict | None:
    return next((e for e in ddns_state().get("entries", []) if e.get("name") == name), None)


def runtime_state() -> dict:
    proc = run(["sudo", "-n", "cat", DDNS_RUNTIME], check_rc=False)
    if proc.returncode != 0:
        return {}
    try:
        return json.loads(proc.stdout or "{}")
    except ValueError:
        return {}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        return

    def do_GET(self):  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        REQUESTS.append(
            {
                "path": parsed.path,
                "query": query,
                "auth": self.headers.get("Authorization", ""),
                "ua": self.headers.get("User-Agent", ""),
            }
        )
        if parsed.path == "/ip":
            code, body = 200, b"203.0.113.18"
        elif parsed.path == "/ipbad":
            code, body = 200, b"not-an-ip"
        elif parsed.path == "/update":
            code, body = 200, b"OK"
        elif parsed.path == "/dyndns":
            expected = "Basic " + base64.b64encode(b"p18user:p18secret").decode("ascii")
            if self.headers.get("Authorization", "") != expected:
                code, body = 401, b"badauth"
            elif query.get("hostname") != ["p18.example.test"]:
                code, body = 200, b"nohost"
            elif query.get("myip") != ["203.0.113.18"]:
                code, body = 200, b"badip"
            else:
                code, body = 200, b"good 203.0.113.18"
        elif parsed.path == "/ipv64":
            if (
                query.get("key") == ["0123456789abcdef0123456789abcdef"]
                and query.get("domain") == ["p18-ipv64.ipv64.net"]
                and query.get("ip") == ["203.0.113.18"]
            ):
                code = 200
                body = json.dumps({"info": "good", "status": "success", "ip": {"ipv4": "203.0.113.18"}}).encode()
            else:
                code = 200
                body = json.dumps({"info": "nohost", "status": "error"}).encode()
        elif parsed.path == "/ipv64deny":
            code = 200
            body = json.dumps({"info": "badauth", "status": "error"}).encode()
        elif parsed.path == "/fail":
            code, body = 500, b"upstream failure"
        else:
            code, body = 404, b"not found"
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Gui:
    def __init__(self) -> None:
        self.jar = http.cookiejar.CookieJar()
        context = ssl._create_unverified_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context),
            urllib.request.HTTPCookieProcessor(self.jar),
        )
        self.csrf = ""

    def get(self, path: str, timeout: int = 120) -> tuple[str, str]:
        with self.opener.open(BASE + path, timeout=timeout) as resp:
            return resp.geturl(), resp.read().decode("utf-8")

    def post(self, path: str, data: list[tuple[str, str]], timeout: int = 180) -> tuple[str, dict, str]:
        body = urllib.parse.urlencode(data).encode("utf-8")
        req = urllib.request.Request(
            BASE + path,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with self.opener.open(req, timeout=timeout) as resp:
            final = resp.geturl()
            return final, urllib.parse.parse_qs(urllib.parse.urlsplit(final).query), resp.read().decode("utf-8")

    def login(self) -> None:
        final, _, _ = self.post("/login", [("username", USER), ("password", PASSWORD)], timeout=60)
        assert "/login" not in final, f"login failed: {final}"
        _, html = self.get("/ddns")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def submit(self, path: str, fields: dict[str, str]) -> tuple[str, dict, str]:
        return self.post(path, [("csrf", self.csrf)] + list(fields.items()))


def cleanup() -> None:
    global SERVER
    if SERVER is not None:
        try:
            SERVER.shutdown()
            SERVER.server_close()
        except Exception:
            pass
        SERVER = None
    if not INITIAL:
        return
    try:
        sudo_write(DDNS_FILE, INITIAL["ddns_text"], "600", "scutarius:scutarius")
        if INITIAL["runtime_text"] is None:
            run(["sudo", "-n", "rm", "-f", DDNS_RUNTIME], check_rc=False)
        else:
            sudo_write(DDNS_RUNTIME, INITIAL["runtime_text"], "600", "root:root")
        helper("ddns-apply")
        print("Restored initial Phase 18 state")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN cleanup failed: {exc}")


def main() -> int:
    global SERVER, BASE_URL
    INITIAL["ddns_text"] = sudo_read(DDNS_FILE)
    proc = run(["sudo", "-n", "cat", DDNS_RUNTIME], check_rc=False)
    INITIAL["runtime_text"] = proc.stdout if proc.returncode == 0 else None
    check(
        "Ausgangszustand: DDNS-State v1, Timer aktiv",
        json.loads(INITIAL["ddns_text"]).get("version") == 1
        and run(["systemctl", "is-enabled", "scutarius-ddns.timer"], check_rc=False).stdout.strip() == "enabled"
        and run(["systemctl", "is-active", "scutarius-ddns.timer"], check_rc=False).stdout.strip() == "active",
    )
    SERVER = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = SERVER.server_address[1]
    BASE_URL = f"http://127.0.0.1:{port}"
    threading.Thread(target=SERVER.serve_forever, daemon=True).start()

    gui = Gui()
    gui.login()
    try:
        # ------------------------------------------------------------- Seite
        _, html = gui.get("/ddns")
        check(
            "Dynamic-DNS-Seite rendert + Menuepunkt DNS aktiv",
            "Dynamic DNS" in html
            and 'class="active" href="/dns"' in html
            and "data-dns-panel" in html
            and 'action="/ddns/run"' in html
            and 'action="/ddns/add"' in html
            and "scutarius-ddns.timer" in html
            and "flash err" not in html,
        )
        status = helper("ddns-status")
        check(
            "DDNS-Status ueber Root-Helfer",
            status.get("ok") is True and status.get("timer") == "active"
            and isinstance(status.get("summary"), dict),
            str(status)[:300],
        )
        for path in ("/etc/systemd/system/scutarius-ddns.service", "/etc/systemd/system/scutarius-ddns.timer"):
            check(f"Unit {path} vorhanden", run(["sudo", "-n", "test", "-f", path], check_rc=False).returncode == 0)
        perms = run(["sudo", "-n", "stat", "-c", "%a %U:%G", DDNS_FILE]).stdout.strip()
        check("ddns.json 0600 scutarius", perms == "600 scutarius:scutarius", perms)
        check("curl vorhanden", run(["which", "curl"], check_rc=False).returncode == 0)

        # --------------------------------------------------------- Validierung
        before = ddns_state()
        _, query, _ = gui.submit(
            "/ddns/add",
            {
                "name": "p18-bad", "provider": "custom", "enabled": "on",
                "hostname": "p18.example.test", "domain": "", "token": "",
                "username": "", "password": "", "url": f"{BASE_URL}/update?host={{hostname}}",
                "interface": "", "ip_url": f"{BASE_URL}/ip",
            },
        )
        check(
            "Custom-URL ohne {ip} abgelehnt",
            bool(query.get("err")) and "Platzhalter {ip}" in query.get("err", [""])[0]
            and ddns_state() == before,
            str(query)[:250],
        )
        _, query, _ = gui.submit(
            "/ddns/add",
            {
                "name": "p18-bad", "provider": "custom", "enabled": "on",
                "hostname": "p18.example.test", "domain": "", "token": "",
                "username": "", "password": "", "url": f"{BASE_URL}/update?ip={{ip}}",
                "interface": "gibtsnicht0", "ip_url": f"{BASE_URL}/ip",
            },
        )
        check(
            "Unbekanntes Interface abgelehnt",
            bool(query.get("err")) and "Unbekanntes Interface" in query.get("err", [""])[0]
            and ddns_state() == before,
            str(query)[:250],
        )
        _, query, _ = gui.submit(
            "/ddns/add",
            {
                "name": "p18-bad", "provider": "duckdns", "enabled": "on",
                "hostname": "", "domain": "bad_domain!", "token": "12345678-abcd",
                "username": "", "password": "", "url": "", "interface": "",
                "ip_url": f"{BASE_URL}/ip",
            },
        )
        check(
            "Ungueltige DuckDNS-Domain abgelehnt",
            bool(query.get("err")) and "DuckDNS-Domain" in query.get("err", [""])[0]
            and ddns_state() == before,
            str(query)[:250],
        )

        # ----------------------------------------------------- Custom-Eintrag
        _, query, _ = gui.submit(
            "/ddns/add",
            {
                "name": "p18-custom", "provider": "custom", "enabled": "on",
                "hostname": "fw01.example.test", "domain": "", "token": "",
                "username": "", "password": "",
                "url": f"{BASE_URL}/update?host={{hostname}}&ip={{ip}}&key=p18key",
                "interface": "", "ip_url": f"{BASE_URL}/ip",
            },
        )
        check("Custom-DDNS-Eintrag anlegen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:300])
        custom = find_entry("p18-custom")
        check(
            "Custom-Eintrag im State",
            custom is not None and custom.get("provider") == "custom"
            and custom.get("url", "").endswith("key=p18key")
            and custom.get("ip_url") == f"{BASE_URL}/ip"
            and custom.get("enabled") is True,
            str(custom),
        )
        assert custom is not None
        custom_id = custom["id"]

        # Update ohne force: Erfolg + Request prüfen
        REQUESTS.clear()
        _, query, _ = gui.submit("/ddns/run", {"id": custom_id})
        check("Manuelles DDNS-Update ok", bool(query.get("ok")) and not query.get("err"), str(query)[:300])
        paths = [r["path"] for r in REQUESTS]
        upd = next((r for r in REQUESTS if r["path"] == "/update"), None)
        check(
            "IP-Ermittlung ueber IP-URL + Custom-Update-Request",
            "/ip" in paths
            and upd is not None
            and upd["query"].get("ip") == ["203.0.113.18"]
            and upd["query"].get("host") == ["fw01.example.test"]
            and upd["query"].get("key") == ["p18key"]
            and "scutarius-ddns" in upd["ua"],
            str(REQUESTS)[:600],
        )
        runtime = runtime_state()
        rec = runtime.get("entries", {}).get(custom_id, {})
        check(
            "Runtime nach Erfolg: Status ok + IP + Zeitstempel",
            rec.get("status") == "ok"
            and rec.get("ip") == "203.0.113.18"
            and bool(rec.get("last_success"))
            and rec.get("last_error") == "",
            str(rec),
        )
        _, html = gui.get("/ddns")
        check(
            "Seite zeigt DDNS-Status + maskiert Secrets",
            "p18-custom" in html and "203.0.113.18" in html and ">OK<" in html
            and "p18key" not in html,
        )

        # Timer-Lauf ohne Änderung: skip, kein /update
        REQUESTS.clear()
        result = helper("ddns-run", "{}")
        check(
            "Timer-Lauf bei gleicher IP: kein Update (skipped)",
            result.get("updated") == 0 and int(result.get("skipped", 0)) >= 1
            and all(r["path"] != "/update" for r in REQUESTS),
            f"result={result} requests={REQUESTS}",
        )
        check(
            "systemd-Service scutarius-ddns.service laeuft durch",
            run(["sudo", "-n", "systemctl", "start", "scutarius-ddns.service"], check_rc=False).returncode == 0
            and run(["systemctl", "show", "-p", "Result", "--value", "scutarius-ddns.service"], check_rc=False).stdout.strip() == "success",
        )

        # Fehlerfall: /fail + Basic Auth, Secret darf nicht im Fehler/UI auftauchen
        _, query, _ = gui.submit(
            "/ddns/update",
            {
                "id": custom_id, "name": "p18-custom", "provider": "custom", "enabled": "on",
                "hostname": "fw01.example.test", "domain": "", "token": "",
                "username": "p18user", "password": "p18secret",
                "url": f"{BASE_URL}/fail?host={{hostname}}&ip={{ip}}",
                "interface": "", "ip_url": f"{BASE_URL}/ip",
            },
        )
        check("Custom-Eintrag auf Fehler-URL aktualisieren ok", bool(query.get("ok")), str(query)[:250])
        REQUESTS.clear()
        _, query, _ = gui.submit("/ddns/run", {"id": custom_id})
        err_text = query.get("err", [""])[0]
        check(
            "Provider-Fehler wird gemeldet (HTTP 500, ohne Secret)",
            bool(query.get("err")) and "fehlgeschlagen" in err_text
            and "HTTP 500" in err_text and "p18secret" not in err_text,
            str(query)[:300],
        )
        rec = runtime_state().get("entries", {}).get(custom_id, {})
        check(
            "Runtime nach Fehler: Status error + letzter Erfolg bleibt",
            rec.get("status") == "error" and "HTTP 500" in str(rec.get("last_error", ""))
            and "p18secret" not in str(rec.get("last_error", "")) and bool(rec.get("last_success")),
            str(rec),
        )
        _, html = gui.get("/ddns")
        check("GUI zeigt Fehler, aber kein Passwort", "p18-custom" in html and "p18secret" not in html)

        # Fehlerhafte IP-URL
        _, query, _ = gui.submit(
            "/ddns/update",
            {
                "id": custom_id, "name": "p18-custom", "provider": "custom", "enabled": "on",
                "hostname": "fw01.example.test", "domain": "", "token": "",
                "username": "", "password": "",
                "url": f"{BASE_URL}/update?host={{hostname}}&ip={{ip}}",
                "interface": "", "ip_url": f"{BASE_URL}/ipbad",
            },
        )
        check("Custom-Eintrag auf schlechte IP-URL aktualisieren ok", bool(query.get("ok")), str(query)[:250])
        REQUESTS.clear()
        _, query, _ = gui.submit("/ddns/run", {"id": custom_id})
        check(
            "Ungueltige IP-URL wird abgelehnt (kein Provider-Request)",
            bool(query.get("err")) and "IP-URL lieferte keine gueltige Adresse" in query.get("err", [""])[0]
            and all(r["path"] != "/update" for r in REQUESTS),
            str(query)[:300],
        )

        # Interface als IP-Quelle
        _, query, _ = gui.submit(
            "/ddns/update",
            {
                "id": custom_id, "name": "p18-custom", "provider": "custom", "enabled": "on",
                "hostname": "fw01.example.test", "domain": "", "token": "",
                "username": "", "password": "",
                "url": f"{BASE_URL}/update?host={{hostname}}&ip={{ip}}",
                "interface": "wan0", "ip_url": f"{BASE_URL}/ipbad",
            },
        )
        check("Custom-Eintrag auf Interface wan0 aktualisieren ok", bool(query.get("ok")), str(query)[:250])
        wan_out = run(["ip", "-4", "-o", "addr", "show", "dev", "wan0"]).stdout
        wan_match = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)/", wan_out)
        assert wan_match is not None
        wan_ip = wan_match.group(1)
        REQUESTS.clear()
        _, query, _ = gui.submit("/ddns/run", {"id": custom_id})
        upd = next((r for r in REQUESTS if r["path"] == "/update"), None)
        check(
            "Interface-IP-Quelle nutzt wan0-Adresse",
            bool(query.get("ok")) and upd is not None and upd["query"].get("ip") == [wan_ip]
            and runtime_state().get("entries", {}).get(custom_id, {}).get("ip") == wan_ip,
            f"{query} {REQUESTS} expected={wan_ip}",
        )

        # Toggle
        _, query, _ = gui.submit("/ddns/toggle", {"id": custom_id})
        custom_now = find_entry("p18-custom")
        check("DDNS-Eintrag deaktivieren ok", bool(query.get("ok")) and custom_now is not None and custom_now.get("enabled") is False)
        _, query, _ = gui.submit("/ddns/toggle", {"id": custom_id})
        custom_now = find_entry("p18-custom")
        check("DDNS-Eintrag aktivieren ok", bool(query.get("ok")) and custom_now is not None and custom_now.get("enabled") is True)

        # -------------------------------------------------------- DynDNS2
        _, query, _ = gui.submit(
            "/ddns/add",
            {
                "name": "p18-bad-dyn", "provider": "dyndns2", "enabled": "on",
                "hostname": "p18.example.test", "domain": "", "token": "",
                "username": "p18user", "password": "", "url": f"{BASE_URL}/dyndns",
                "interface": "", "ip_url": f"{BASE_URL}/ip",
            },
        )
        check(
            "DynDNS2 ohne Passwort abgelehnt",
            bool(query.get("err")) and "Passwort fehlt" in query.get("err", [""])[0],
            str(query)[:250],
        )
        _, query, _ = gui.submit(
            "/ddns/add",
            {
                "name": "p18-dyndns2", "provider": "dyndns2", "enabled": "on",
                "hostname": "p18.example.test", "domain": "", "token": "",
                "username": "p18user", "password": "p18secret", "url": f"{BASE_URL}/dyndns",
                "interface": "", "ip_url": f"{BASE_URL}/ip",
            },
        )
        check("DynDNS2-Eintrag anlegen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:300])
        dyn = find_entry("p18-dyndns2")
        check(
            "DynDNS2 im State gespeichert",
            dyn is not None and dyn.get("provider") == "dyndns2"
            and dyn.get("hostname") == "p18.example.test"
            and dyn.get("username") == "p18user" and dyn.get("url") == f"{BASE_URL}/dyndns",
            str(dyn),
        )
        assert dyn is not None
        dyn_id = dyn["id"]
        REQUESTS.clear()
        _, query, _ = gui.submit("/ddns/run", {"id": dyn_id})
        req = next((r for r in REQUESTS if r["path"] == "/dyndns"), None)
        expected_auth = "Basic " + base64.b64encode(b"p18user:p18secret").decode("ascii")
        check(
            "DynDNS2-Update mit Basic Auth + hostname/myip",
            bool(query.get("ok")) and req is not None
            and req["auth"] == expected_auth
            and req["query"].get("hostname") == ["p18.example.test"]
            and req["query"].get("myip") == ["203.0.113.18"]
            and runtime_state().get("entries", {}).get(dyn_id, {}).get("status") == "ok",
            f"{query} {REQUESTS}",
        )
        _, html = gui.get("/ddns")
        check(
            "Seite zeigt beide Eintraege ohne Secrets",
            "p18-custom" in html and "p18-dyndns2" in html
            and "p18secret" not in html and "p18key" not in html,
        )

        # ------------------------------------------------------------ IPv64
        IPV64_TOKEN = "0123456789abcdef0123456789abcdef"
        before_ipv64 = ddns_state()
        _, query, _ = gui.submit(
            "/ddns/add",
            {
                "name": "p18-ipv64", "provider": "ipv64", "enabled": "on",
                "domain": "p18-ipv64.ipv64.net", "token": "",
                "hostname": "", "username": "", "password": "", "url": f"{BASE_URL}/ipv64",
                "interface": "", "ip_url": f"{BASE_URL}/ip",
            },
        )
        check(
            "IPv64 ohne Token abgelehnt",
            bool(query.get("err")) and "IPv64-Update-Token fehlt" in query.get("err", [""])[0]
            and ddns_state() == before_ipv64,
            str(query)[:250],
        )
        _, query, _ = gui.submit(
            "/ddns/add",
            {
                "name": "p18-ipv64", "provider": "ipv64", "enabled": "on",
                "domain": "p18-ipv64.ipv64.net", "token": IPV64_TOKEN,
                "hostname": "", "username": "", "password": "", "url": f"{BASE_URL}/ipv64",
                "interface": "", "ip_url": f"{BASE_URL}/ip",
            },
        )
        check("IPv64-Eintrag anlegen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:300])
        ipv64 = find_entry("p18-ipv64")
        check(
            "IPv64 im State (Domain, Token, optionaler Endpunkt)",
            ipv64 is not None and ipv64.get("provider") == "ipv64"
            and ipv64.get("domain") == "p18-ipv64.ipv64.net"
            and ipv64.get("hostname") == "p18-ipv64.ipv64.net"
            and ipv64.get("token") == IPV64_TOKEN
            and ipv64.get("url") == f"{BASE_URL}/ipv64",
            str(ipv64),
        )
        assert ipv64 is not None
        ipv64_id = ipv64["id"]
        REQUESTS.clear()
        _, query, _ = gui.submit("/ddns/run", {"id": ipv64_id})
        req = next((r for r in REQUESTS if r["path"] == "/ipv64"), None)
        check(
            "IPv64-Update: key/domain/ip + JSON success",
            bool(query.get("ok")) and req is not None
            and req["query"].get("key") == [IPV64_TOKEN]
            and req["query"].get("domain") == ["p18-ipv64.ipv64.net"]
            and req["query"].get("ip") == ["203.0.113.18"]
            and req["auth"] == ""
            and runtime_state().get("entries", {}).get(ipv64_id, {}).get("status") == "ok",
            f"{query} {REQUESTS}",
        )
        _, html = gui.get("/ddns")
        check(
            "Seite zeigt IPv64.net ohne Token",
            "p18-ipv64" in html and "IPv64.net" in html and IPV64_TOKEN not in html,
        )
        _, query, _ = gui.submit(
            "/ddns/update",
            {
                "id": ipv64_id, "name": "p18-ipv64", "provider": "ipv64", "enabled": "on",
                "domain": "p18-ipv64.ipv64.net", "token": "",
                "hostname": "", "username": "", "password": "", "url": f"{BASE_URL}/ipv64deny",
                "interface": "", "ip_url": f"{BASE_URL}/ip",
            },
        )
        ipv64 = find_entry("p18-ipv64")
        check(
            "IPv64 bearbeiten mit leerem Token behaelt Secret",
            bool(query.get("ok")) and ipv64 is not None and ipv64.get("token") == IPV64_TOKEN
            and ipv64.get("url") == f"{BASE_URL}/ipv64deny",
            str(query)[:250],
        )
        _, query, _ = gui.submit("/ddns/run", {"id": ipv64_id})
        err_text = query.get("err", [""])[0]
        check(
            "IPv64 JSON-Fehler (badauth) wird gemeldet, Token bleibt geheim",
            bool(query.get("err")) and "IPv64.net lehnte das Update ab" in err_text
            and "badauth" in err_text and IPV64_TOKEN not in err_text,
            str(query)[:300],
        )
        rec = runtime_state().get("entries", {}).get(ipv64_id, {})
        check(
            "IPv64-Fehler im Runtime-Status",
            rec.get("status") == "error" and "badauth" in str(rec.get("last_error", ""))
            and IPV64_TOKEN not in str(rec.get("last_error", "")),
            str(rec),
        )
        _, query, _ = gui.submit(
            "/ddns/update",
            {
                "id": ipv64_id, "name": "p18-ipv64", "provider": "ipv64", "enabled": "on",
                "domain": "p18-ipv64.ipv64.net", "token": "",
                "hostname": "", "username": "", "password": "", "url": f"{BASE_URL}/ipv64",
                "interface": "", "ip_url": f"{BASE_URL}/ip",
            },
        )
        check("IPv64-Endpunkt zurueckstellen ok", bool(query.get("ok")), str(query)[:250])

        # ------------------------------------------------------------- Audit
        audit = sudo_read("/var/log/scutarius/audit.log")
        for needle in ("ddns.add", "ddns.update", "ddns.toggle", "ddns.run"):
            check(f"Audit-Log enthaelt {needle}", needle in audit)

        # ----------------------------------------------------------- Cleanup
        for entry_id, name in ((custom_id, "p18-custom"), (dyn_id, "p18-dyndns2"), (ipv64_id, "p18-ipv64")):
            _, query, _ = gui.submit("/ddns/delete", {"id": entry_id})
            check(f"DDNS-Eintrag {name} loeschen ok", bool(query.get("ok")) and find_entry(name) is None, str(query)[:250])
        check("DDNS-State nach Cleanup wie initial", ddns_state() == json.loads(INITIAL["ddns_text"]))
        _, html = gui.get("/ddns")
        check("DDNS-Seite nach Cleanup fehlerfrei", "flash err" not in html and "Dynamic DNS" in html)
        for unit in ("scutarius", "scutarius-ddns.timer"):
            st = run(["systemctl", "is-active", unit], check_rc=False).stdout.strip()
            check(f"Dienst {unit} am Ende aktiv", st == "active", st)

        print()
        if FAILURES:
            print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
            return 1
        print("All Phase 18 live tests passed.")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"FATAL: {type(exc).__name__}: {exc}")
        FAILURES.append(f"FATAL {exc}")
        return 1
    finally:
        cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
