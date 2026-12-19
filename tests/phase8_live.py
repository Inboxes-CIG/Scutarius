"""Live test for Phase 8: DNS filter (dnsmasq) via GUI + root helper.

Runs on fw01 against https://192.168.56.10:8443. Uses a local HTTP server as
blocklist source, real DNS queries against dnsmasq on 127.0.0.1:53, tests
custom rules/allowlist/modes/roles and restores the initial state.

    python3 tests/phase8_live.py
"""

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
STATE_DIR = "/etc/scutarius"
FILTER_STATE = f"{STATE_DIR}/dns-filter.json"
FILTER_CONF = "/etc/dnsmasq.d/scutarius-filter.conf"
USERS_FILE = f"{STATE_DIR}/users.json"
TEMP_USER_PASS = "P8Temp!Pass99"
FAILURES: list[str] = []
INITIAL: dict[str, object] = {}


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def run(cmd: list[str], check_rc: bool = True, timeout: int = 120, input_text: str | None = None) -> subprocess.CompletedProcess:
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


def sudo_write(path: str, text: str, mode: str | None = None, owner: str | None = None) -> None:
    data = base64.b64encode(text.encode("utf-8")).decode("ascii")
    cmd = f"printf '%s' '{data}' | base64 -d > {path}"
    if owner:
        cmd += f" && chown {owner} {path}"
    if mode:
        cmd += f" && chmod {mode} {path}"
    run(["sudo", "-n", "bash", "-c", cmd])


def helper(action: str, *args: str, input_text: str | None = None, timeout: int = 120) -> dict:
    proc = run(
        ["sudo", "-n", "/usr/local/sbin/scutarius-root", action, *args],
        input_text=input_text,
        timeout=timeout,
    )
    try:
        return json.loads(proc.stdout)
    except ValueError as exc:
        raise RuntimeError(f"helper {action}: invalid JSON: {proc.stdout[:200]} {proc.stderr[:200]}") from exc


def filter_state() -> dict:
    return json.loads(sudo_read(FILTER_STATE))


def conf_text() -> str:
    return sudo_read(FILTER_CONF)


def dig(name: str, qtype: str = "A") -> str:
    proc = run(
        ["dig", "+time=2", "+tries=1", "+short", "@127.0.0.1", name, qtype],
        check_rc=False,
        timeout=12,
    )
    return proc.stdout.strip()


def dig_status(name: str, qtype: str = "A") -> str:
    proc = run(
        ["dig", "+time=2", "+tries=1", "@127.0.0.1", name, qtype],
        check_rc=False,
        timeout=12,
    )
    match = re.search(r"status:\s*([A-Z]+)", proc.stdout)
    return match.group(1) if match else ""


class ListHandler(http.server.BaseHTTPRequestHandler):
    routes: dict[str, tuple[int, bytes]] = {}

    def do_GET(self) -> None:  # noqa: N802
        status, body = self.routes.get(self.path.split("?")[0], (404, b"not found\n"))
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        return


class ListServer:
    def __init__(self) -> None:
        self.httpd: http.server.ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None
        self.port = 0

    def start(self) -> None:
        ListHandler.routes = {
            "/list.txt": (
                200,
                (
                    "# P8 test blocklist\n"
                    "! adblock comment\n"
                    "0.0.0.0 ads.p8.test\n"
                    "127.0.0.1 tracker.p8.test\n"
                    "plain.p8.test\n"
                    "||adblock.p8.test^\n"
                    "0.0.0.0 example.com # real domain\n"
                    "0.0.0.0 duplicate.p8.test\n"
                    "0.0.0.0 duplicate.p8.test\n"
                    "bad_domain\n"
                ).encode("utf-8"),
            ),
            "/empty.txt": (200, b"# no domains\nbad domain\nlocalhost\n"),
            "/second.txt": (200, b"0.0.0.0 second.p8.test\n"),
            "/huge.txt": (200, b"0.0.0.0 huge.p8.test\n" + b"#" * 2_000_100),
        }
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ListHandler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None
        if self.thread is not None:
            self.thread.join(timeout=2)
            self.thread = None


class Gui:
    def __init__(self, username: str = USER, password: str = PASSWORD) -> None:
        self.username = username
        self.password = password
        self.jar = http.cookiejar.CookieJar()
        context = ssl._create_unverified_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context),
            urllib.request.HTTPCookieProcessor(self.jar),
        )
        self.csrf = ""

    def get(self, path: str, timeout: int = 60) -> tuple[str, str]:
        with self.opener.open(BASE + path, timeout=timeout) as resp:
            return resp.geturl(), resp.read().decode("utf-8")

    def post(self, path: str, data: list[tuple[str, str]], timeout: int = 120) -> tuple[str, dict, str]:
        body = urllib.parse.urlencode(data).encode("utf-8")
        req = urllib.request.Request(
            BASE + path,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with self.opener.open(req, timeout=timeout) as resp:
            final = resp.geturl()
            html = resp.read().decode("utf-8")
        return final, urllib.parse.parse_qs(urllib.parse.urlsplit(final).query), html

    def login(self) -> None:
        final, _, _ = self.post("/login", [("username", self.username), ("password", self.password)])
        assert "/login" not in final, f"login failed for {self.username}: {final}"
        _, html = self.get("/dnsfilter")
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        assert match, "CSRF token missing"
        self.csrf = match.group(1)

    def submit(self, path: str, fields: dict[str, str], timeout: int = 120) -> tuple[str, dict, str]:
        data = [("csrf", self.csrf)] + [(k, v) for k, v in fields.items()]
        return self.post(path, data, timeout=timeout)


def force_restore() -> None:
    if not INITIAL:
        return
    try:
        sudo_write(FILTER_STATE, json.dumps(INITIAL["state"], indent=2, ensure_ascii=False) + "\n", mode="600", owner="scutarius:scutarius")
        helper("dns-filter-apply")
        if "users" in INITIAL:
            sudo_write(USERS_FILE, str(INITIAL["users"]), mode="600", owner="scutarius:scutarius")
        print("Restored initial Phase 8 state")
    except Exception as exc:  # noqa: BLE001
        print(f"WARN force_restore failed: {exc}")


def main() -> int:
    INITIAL["state"] = filter_state()
    INITIAL["conf"] = conf_text()
    INITIAL["users"] = sudo_read(USERS_FILE)
    check(
        "Ausgangszustand: dns-filter v1, Drop-in vorhanden",
        INITIAL["state"].get("version") == 1 and "GENERATED by scutarius" in INITIAL["conf"],
        str(INITIAL["state"])[:200],
    )
    check(
        "Ausgangszustand: Filter deaktiviert + leere Listen",
        INITIAL["state"].get("enabled") is False
        and INITIAL["state"].get("mode") == "nullip"
        and INITIAL["state"].get("custom_block") == []
        and INITIAL["state"].get("custom_allow") == []
        and INITIAL["state"].get("sources") == [],
        str(INITIAL["state"])[:300],
    )
    check("dnsmasq-Dienst aktiv", run(["systemctl", "is-active", "dnsmasq"], check_rc=False).stdout.strip() == "active")
    check("dnsmasq-Drop-in anfangs ohne Sperrregeln", "address=/" not in INITIAL["conf"] and "local=/" not in INITIAL["conf"])

    server = ListServer()
    server.start()
    gui = Gui()
    gui.login()
    created_users: list[str] = []
    created_sources: list[str] = []

    try:
        _, html = gui.get("/dnsfilter")
        check(
            "DNS-Filter-Seite rendert Status, Custom-Listen und Quellen",
            "DNS-Filter (dnsmasq)" in html
            and "Custom-Blockliste" in html
            and "Allowlist (Ausnahmen)" in html
            and "Blocklist-Quellen" in html
            and 'action="/dnsfilter/update"' in html
            and 'href="/dns"' in html,
        )
        check(
            "Navigation enthält gemeinsamen DNS-Menüpunkt ohne Altlinks",
            'href="/dns"' in html and 'href="/dnsfilter"' not in html and 'href="/ddns"' not in html,
        )

        # ------------------------------------------------------- custom (off)
        _, query, _ = gui.submit(
            "/dnsfilter/custom/add",
            {"kind": "block", "domains": "ADS.p8.test\nblocked.p8.test, *.wild.p8.test, ads.p8.test"},
        )
        check("Custom-Block domains hinzufügen (deaktiviert) ok", bool(query.get("ok")) and not query.get("err"), str(query)[:200])
        st = filter_state()
        check(
            "Custom-Block normalisiert, dedup und sortiert",
            st["custom_block"] == ["ads.p8.test", "blocked.p8.test", "wild.p8.test"],
            str(st["custom_block"]),
        )
        check("Deaktivierter Filter schreibt keine Sperrregeln", "address=/" not in conf_text() and "deaktiviert" in conf_text())
        check("Deaktiviert: blocked domain wird nicht geblockt", dig("ads.p8.test") != "0.0.0.0")

        before = filter_state()
        _, query, _ = gui.submit("/dnsfilter/custom/add", {"kind": "block", "domains": "bad_domain"})
        check("Ungültige Domain abgelehnt", bool(query.get("err")) and "ungueltige" in query.get("err", [""])[0].lower(), str(query)[:200])
        check("Ungültige Domain ändert State nicht", filter_state() == before)
        _, query, _ = gui.submit("/dnsfilter/custom/add", {"kind": "evil", "domains": "x.example.com"})
        check("Ungültiger Listentyp abgelehnt", bool(query.get("err")) and not query.get("ok"))

        _, query, _ = gui.submit("/dnsfilter/custom/add", {"kind": "allow", "domains": "www.example.com\nallowed.p8.test"})
        check("Custom-Allow hinzufügen ok", bool(query.get("ok")))
        check("Allow-Liste normalisiert", filter_state()["custom_allow"] == ["allowed.p8.test", "www.example.com"])
        _, query, _ = gui.submit("/dnsfilter/custom/delete", {"kind": "allow", "domain": "allowed.p8.test"})
        check("Custom-Allow löschen ok", bool(query.get("ok")))
        check("Allow-Liste nach Löschen", filter_state()["custom_allow"] == ["www.example.com"])
        _, query, _ = gui.submit("/dnsfilter/custom/delete", {"kind": "block", "domain": "not-there.example.com"})
        check("Löschen nicht vorhandener Domain abgelehnt", bool(query.get("err")))

        # ------------------------------------------------------- enable nullip
        _, query, _ = gui.submit("/dnsfilter/settings", {"enabled": "on", "mode": "nullip"})
        check("Filter aktivieren (nullip) ok", bool(query.get("ok")) and not query.get("err"), str(query)[:200])
        st = filter_state()
        check("State enabled=true mode=nullip", st["enabled"] is True and st["mode"] == "nullip")
        conf = conf_text()
        check(
            "Drop-in enthält Null-IP-Regeln + Allow-Override",
            "address=/ads.p8.test/0.0.0.0" in conf
            and "address=/ads.p8.test/::" in conf
            and "address=/wild.p8.test/0.0.0.0" in conf
            and "address=/blocked.p8.test/0.0.0.0" in conf
            and "server=/www.example.com/#" in conf
            and "local=/" not in conf
            and "# Modus: nullip - 3 Sperrdomains, 1 Allowlist-Eintraege" in conf,
            conf[:600],
        )
        check("DNS: ads.p8.test A -> 0.0.0.0", dig("ads.p8.test", "A") == "0.0.0.0", dig("ads.p8.test", "A"))
        check("DNS: ads.p8.test AAAA -> ::", dig("ads.p8.test", "AAAA") == "::", dig("ads.p8.test", "AAAA"))
        check("DNS: Subdomain von wild.p8.test geblockt", dig("sub.wild.p8.test", "A") == "0.0.0.0")
        normal = dig("one.one.one.one", "A")
        check("DNS: normale Domain weiterhin auflösbar", normal != "0.0.0.0" and bool(normal), normal)

        conf_before = conf_text()
        _, query, _ = gui.submit("/dnsfilter/settings", {"enabled": "on", "mode": "drop"})
        check("Ungültiger Modus abgelehnt", bool(query.get("err")))
        check("Ungültiger Modus ändert State/Konfiguration nicht", filter_state()["mode"] == "nullip" and conf_text() == conf_before)

        # ------------------------------------------------------------- sources
        list_url = f"http://127.0.0.1:{server.port}/list.txt"
        _, query, _ = gui.submit(
            "/dnsfilter/source/add",
            {"name": "P8 Local List", "description": "Phase8 Test", "url": list_url, "enabled": "on"},
        )
        check("Quelle anlegen ok", bool(query.get("ok")) and not query.get("err"), str(query)[:200])
        st = filter_state()
        source = next((s for s in st["sources"] if s["name"] == "P8 Local List"), None)
        check("Quelle im State, noch nicht geladen", bool(source) and source["domains"] == [] and source["updated_at"] == 0 and source["enabled"] is True)
        assert source is not None
        source_id = source["id"]
        created_sources.append(source_id)
        _, query, _ = gui.submit(
            "/dnsfilter/source/add",
            {"name": "P8 Bad URL", "description": "", "url": "file:///etc/passwd", "enabled": "on"},
        )
        check("Quelle mit file://-URL abgelehnt", bool(query.get("err")))
        _, query, _ = gui.submit(
            "/dnsfilter/source/add",
            {"name": "P8 Local List", "description": "", "url": list_url, "enabled": "on"},
        )
        check("Doppelter Quellenname abgelehnt", bool(query.get("err")))
        check("Quellen-State nach Fehlern unverändert (1 Quelle)", len(filter_state()["sources"]) == 1)

        _, query, _ = gui.submit(
            "/dnsfilter/source/add",
            {"name": "P8 Missing", "description": "", "url": f"http://127.0.0.1:{server.port}/missing", "enabled": "on"},
        )
        check("Zweite (fehlerhafte) Quelle anlegen ok", bool(query.get("ok")))
        missing_source = next(s for s in filter_state()["sources"] if s["name"] == "P8 Missing")
        missing_id = missing_source["id"]
        created_sources.append(missing_id)

        _, query, _ = gui.submit("/dnsfilter/update", {}, timeout=180)
        check(
            "Quellen aktualisieren: 1 ok, 1 Fehler gemeldet",
            bool(query.get("ok")) and "1 ok, 1 Fehler" in query.get("ok", [""])[0],
            str(query)[:250],
        )
        st = filter_state()
        source = next(s for s in st["sources"] if s["id"] == source_id)
        missing_source = next(s for s in st["sources"] if s["id"] == missing_id)
        expected_domains = sorted(
            [
                "ads.p8.test",
                "tracker.p8.test",
                "plain.p8.test",
                "adblock.p8.test",
                "example.com",
                "duplicate.p8.test",
            ]
        )
        check(
            "Quelle geladen: Domains geparst/validiert, Zeit+Fehler",
            source["domains"] == expected_domains and source["updated_at"] > 0 and source["error"] == "",
            str(source)[:400],
        )
        check(
            "Fehlerhafte Quelle behält alte Domains + Fehlermeldung",
            missing_source["domains"] == [] and "404" in missing_source["error"],
            str(missing_source)[:200],
        )
        conf = conf_text()
        check(
            "Drop-in enthält Quellen-Domains",
            "address=/example.com/0.0.0.0" in conf
            and "address=/plain.p8.test/0.0.0.0" in conf
            and "address=/adblock.p8.test/0.0.0.0" in conf
            and "address=/duplicate.p8.test/0.0.0.0" in conf,
            conf[:800],
        )
        _, html = gui.get("/dnsfilter")
        check(
            "Seite zeigt Quelle, Domains und Fehler",
            "P8 Local List" in html
            and "P8 Missing" in html
            and ">6<" in html
            and "Fehler" in html
            and "404" in html,
        )
        check("DNS: example.com (Quelle) A -> 0.0.0.0", dig("example.com", "A") == "0.0.0.0")
        check("DNS: example.com AAAA -> ::", dig("example.com", "AAAA") == "::")
        allowed_answer = dig("www.example.com", "A")
        check(
            "DNS: Allowlist www.example.com umgeht geblockte Parent-Domain",
            allowed_answer != "0.0.0.0" and allowed_answer != "::" and dig_status("www.example.com") != "NXDOMAIN",
            f"answer={allowed_answer!r} status={dig_status('www.example.com')}",
        )
        check("DNS: ads.p8.test bleibt geblockt", dig("ads.p8.test", "A") == "0.0.0.0")
        check("DNS: tracker.p8.test geblockt", dig("tracker.p8.test", "A") == "0.0.0.0")
        check("DNS: plain.p8.test geblockt", dig("plain.p8.test", "A") == "0.0.0.0")
        check("DNS: adblock.p8.test geblockt", dig("adblock.p8.test", "A") == "0.0.0.0")
        normal = dig("one.one.one.one", "A")
        check("DNS: normale Domain bleibt erlaubt", normal != "0.0.0.0" and bool(normal), normal)

        _, query, _ = gui.submit("/dnsfilter/source/delete", {"id": missing_id})
        check("Fehlerhafte Quelle löschen ok", bool(query.get("ok")))
        created_sources.remove(missing_id)
        check("Nur noch eine Quelle im State", [s["id"] for s in filter_state()["sources"]] == [source_id])

        # toggle source off/on
        _, query, _ = gui.submit("/dnsfilter/source/toggle", {"id": source_id})
        check("Quelle deaktivieren ok", bool(query.get("ok")))
        st = filter_state()
        check("Quelle enabled=false, Domains bleiben erhalten", st["sources"][0]["enabled"] is False and len(st["sources"][0]["domains"]) == 6)
        conf = conf_text()
        check("Deaktivierte Quelle nicht im Drop-in", "address=/example.com/" not in conf and "address=/ads.p8.test/0.0.0.0" in conf, conf[:500])
        check("DNS: example.com nach Deaktivierung nicht mehr geblockt", dig("example.com", "A") != "0.0.0.0")
        _, query, _ = gui.submit("/dnsfilter/source/toggle", {"id": source_id})
        check("Quelle wieder aktivieren ok", bool(query.get("ok")))
        check("DNS: example.com wieder geblockt", dig("example.com", "A") == "0.0.0.0")

        # only failing source enabled -> update error & empty-list error
        _, query, _ = gui.submit("/dnsfilter/source/toggle", {"id": source_id})
        check("Hauptquelle für Fehlertest deaktiviert", bool(query.get("ok")))
        _, query, _ = gui.submit(
            "/dnsfilter/source/add",
            {"name": "P8 Empty", "description": "", "url": f"http://127.0.0.1:{server.port}/empty.txt", "enabled": "on"},
        )
        check("Quelle auf leere Liste anlegen ok", bool(query.get("ok")))
        empty_id = next(s["id"] for s in filter_state()["sources"] if s["name"] == "P8 Empty")
        created_sources.append(empty_id)
        _, query, _ = gui.submit("/dnsfilter/update", {}, timeout=180)
        check(
            "Update nur mit leerer Liste: Fehler gemeldet",
            bool(query.get("err")) and "0 ok, 1 Fehler" in query.get("err", [""])[0],
            str(query)[:250],
        )
        empty_state = next(s for s in filter_state()["sources"] if s["id"] == empty_id)
        check("Leere Liste: Quellenfehler gespeichert", "Keine gueltigen Domains" in empty_state["error"], str(empty_state)[:200])
        _, query, _ = gui.submit("/dnsfilter/source/delete", {"id": empty_id})
        check("Leere Quelle löschen ok", bool(query.get("ok")))
        created_sources.remove(empty_id)
        _, query, _ = gui.submit("/dnsfilter/source/toggle", {"id": source_id})
        check("Hauptquelle wieder aktivieren ok", bool(query.get("ok")))
        check("DNS: example.com wieder geblockt", dig("example.com", "A") == "0.0.0.0")

        huge = helper(
            "dns-filter-fetch",
            input_text=json.dumps({"sources": [{"id": "huge", "url": f"http://127.0.0.1:{server.port}/huge.txt"}]}),
            timeout=60,
        )
        check(
            "Root-Helfer lehnt zu große Liste ab (>2 MB)",
            huge.get("ok") is True and huge.get("results", {}).get("huge", {}).get("ok") is False
            and "zu gross" in huge["results"]["huge"].get("error", ""),
            str(huge)[:300],
        )

        # ------------------------------------------------------- nxdomain mode
        _, query, _ = gui.submit("/dnsfilter/settings", {"enabled": "on", "mode": "nxdomain"})
        check("Modus nxdomain anwenden ok", bool(query.get("ok")) and not query.get("err"))
        st = filter_state()
        conf = conf_text()
        check(
            "nxdomain-Drop-in nutzt local=, kein address=",
            st["mode"] == "nxdomain"
            and "local=/ads.p8.test/" in conf
            and "local=/example.com/" in conf
            and "server=/www.example.com/#" in conf
            and "address=/" not in conf,
            conf[:800],
        )
        check("DNS: ads.p8.test NXDOMAIN", dig_status("ads.p8.test") == "NXDOMAIN", dig_status("ads.p8.test"))
        check("DNS: example.com NXDOMAIN", dig_status("example.com") == "NXDOMAIN", dig_status("example.com"))
        allowed_status = dig_status("www.example.com")
        check("DNS: Allowlist unter nxdomain nicht NXDOMAIN", allowed_status != "NXDOMAIN", allowed_status)
        check("DNS: normale Domain unter nxdomain auflösbar", dig("one.one.one.one") != "")

        _, query, _ = gui.submit("/dnsfilter/custom/delete", {"kind": "block", "domain": "blocked.p8.test"})
        check("Custom-Block im aktiven Filter löschen ok", bool(query.get("ok")))
        check("Gelöschte Domain aus Drop-in entfernt", "local=/blocked.p8.test/" not in conf_text() and "blocked.p8.test" not in filter_state()["custom_block"])

        # ------------------------------------------------------------- disable
        _, query, _ = gui.submit("/dnsfilter/settings", {"enabled": "", "mode": "nullip"})
        check("Filter deaktivieren ok", bool(query.get("ok")))
        st = filter_state()
        conf = conf_text()
        check(
            "Deaktiviert: State behält Listen, Drop-in ohne Regeln",
            st["enabled"] is False
            and st["custom_block"] == ["ads.p8.test", "wild.p8.test"]
            and len(st["sources"]) == 1
            and "deaktiviert" in conf
            and "address=/" not in conf
            and "local=/" not in conf
            and "server=/" not in conf,
            conf[:400],
        )
        check("DNS: ads.p8.test nach Deaktivierung nicht 0.0.0.0", dig("ads.p8.test") != "0.0.0.0")

        # ------------------------------------------------------------- readonly
        _, query, _ = gui.submit(
            "/system/users/add",
            {"username": "p8ro", "role": "readonly", "password": TEMP_USER_PASS, "password_confirm": TEMP_USER_PASS},
        )
        check("Temporärer Readonly-Benutzer p8ro angelegt", bool(query.get("ok")), str(query)[:200])
        created_users.append("p8ro")
        ro = Gui("p8ro", TEMP_USER_PASS)
        ro.login()
        _, ro_html = ro.get("/dnsfilter")
        check("Readonly: DNS-Filter-Seite sichtbar", "DNS-Filter (dnsmasq)" in ro_html and 'href="/dns"' in ro_html)
        before = filter_state()
        final, query, _ = ro.submit("/dnsfilter/settings", {"enabled": "on", "mode": "nullip"})
        check(
            "Readonly: POST /dnsfilter/settings blockiert",
            bool(query.get("err")) and "Read-only" in query.get("err", [""])[0],
            str(query)[:200],
        )
        check("Readonly: State unverändert", filter_state() == before)

        audit = sudo_read("/var/log/scutarius/audit.log")
        for needle in (
            "dnsfilter.settings",
            "dnsfilter.custom.add",
            "dnsfilter.custom.delete",
            "dnsfilter.source.add",
            "dnsfilter.source.delete",
            "dnsfilter.source.toggle",
            "dnsfilter.update",
            "access.denied",
        ):
            check(f"Audit-Log enthält {needle}", needle in audit)
        status = helper("dns-filter-status")
        check(
            "Helper dns-filter-status liefert Zusammenfassung + dnsmasq",
            status.get("ok") is True
            and status.get("dnsmasq") == "active"
            and status.get("summary", {}).get("effective_blocked") == 7
            and status.get("summary", {}).get("source_domains") == 6,
            str(status)[:300],
        )

        # -------------------------------------------------------------- cleanup
        for domain in ("ads.p8.test", "wild.p8.test"):
            _, query, _ = gui.submit("/dnsfilter/custom/delete", {"kind": "block", "domain": domain})
            check(f"Cleanup: Custom-Block {domain} entfernt", bool(query.get("ok")))
        _, query, _ = gui.submit("/dnsfilter/custom/delete", {"kind": "allow", "domain": "www.example.com"})
        check("Cleanup: Custom-Allow entfernt", bool(query.get("ok")))
        for sid in list(created_sources):
            _, query, _ = gui.submit("/dnsfilter/source/delete", {"id": sid})
            check(f"Cleanup: Quelle {sid} entfernt", bool(query.get("ok")))
            created_sources.remove(sid)
        check("State nach Cleanup wie initial", filter_state() == INITIAL["state"], str(filter_state())[:300])
        check("Drop-in nach Cleanup wie initial", conf_text() == INITIAL["conf"])

        for uname in list(created_users):
            _, query, _ = gui.submit("/system/users/delete", {"username": uname})
            check(f"Temporärer Benutzer {uname} gelöscht", bool(query.get("ok")))
            created_users.remove(uname)
        users_after = json.loads(sudo_read(USERS_FILE))
        check("Keine Testbenutzer mehr in users.json", "p8ro" not in users_after)

        _, html = gui.get("/dnsfilter")
        check(
            "DNS-Filter-Seite nach Cleanup fehlerfrei",
            "flash err" not in html
            and "Keine Custom-Blockeinträge" in html
            and "Keine Allowlist-Einträge" in html
            and "Noch keine Blocklist-Quellen angelegt" in html,
        )
        check("dnsmasq am Ende aktiv", run(["systemctl", "is-active", "dnsmasq"], check_rc=False).stdout.strip() == "active")
        check("dnsmasq --test am Ende ok", run(["dnsmasq", "--test", "-C", FILTER_CONF], check_rc=False).returncode == 0)

        print()
        if FAILURES:
            force_restore()
            print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
            return 1
        print("All Phase 8 live tests passed.")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"FATAL: {type(exc).__name__}: {exc}")
        force_restore()
        FAILURES.append(f"FATAL {exc}")
        return 1
    finally:
        server.stop()


if __name__ == "__main__":
    raise SystemExit(main())
